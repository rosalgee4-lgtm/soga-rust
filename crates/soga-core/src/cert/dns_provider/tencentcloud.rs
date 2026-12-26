use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderValue, header};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use soga_common::http::{default_client, send_checked};
use time::OffsetDateTime;

use super::api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, require_dns_credential, split_root_and_sub,
};

const DEFAULT_TC_HOST: &str = "dnspod.tencentcloudapi.com";
const DEFAULT_TC_ENDPOINT: &str = "https://dnspod.tencentcloudapi.com";
const TC_SERVICE: &str = "dnspod";
const TC_VERSION: &str = "2021-03-23";
const TC_CONTENT_TYPE: &str = "application/json; charset=utf-8";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct TencentCloudProvider {
    client: Client,
    endpoint: String,
    host: String,
    secret_id: String,
    secret_key: String,
}

#[derive(Debug, Serialize)]
struct TcCreateRecordReq<'a> {
    #[serde(rename = "Domain")]
    domain: &'a str,
    #[serde(rename = "SubDomain")]
    sub_domain: &'a str,
    #[serde(rename = "RecordType")]
    record_type: &'static str,
    #[serde(rename = "RecordLine")]
    record_line: &'static str,
    #[serde(rename = "Value")]
    value: &'a str,
    #[serde(rename = "TTL")]
    ttl: u64,
}

#[derive(Debug, Serialize)]
struct TcDeleteRecordReq<'a> {
    #[serde(rename = "Domain")]
    domain: &'a str,
    #[serde(rename = "RecordId")]
    record_id: u64,
}

#[derive(Debug, Serialize)]
struct TcDescribeRecordListReq<'a> {
    #[serde(rename = "Domain")]
    domain: &'a str,
    #[serde(rename = "Subdomain")]
    subdomain: &'a str,
    #[serde(rename = "RecordType")]
    record_type: &'static str,
}

#[derive(Debug, Deserialize)]
struct TcEnvelope<T> {
    #[serde(rename = "Response")]
    response: T,
}

#[derive(Debug, Deserialize)]
struct TcError {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "Message")]
    message: String,
}

#[derive(Debug, Deserialize)]
struct TcCreateRecordResp {
    #[serde(rename = "RecordId")]
    record_id: Option<u64>,
    #[serde(rename = "Error")]
    error: Option<TcError>,
}

#[derive(Debug, Deserialize)]
struct TcDeleteRecordResp {
    #[serde(rename = "Error")]
    error: Option<TcError>,
}

#[derive(Debug, Deserialize)]
struct TcRecordListItem {
    #[serde(rename = "RecordId")]
    record_id: u64,
    #[serde(rename = "Value")]
    value: String,
}

#[derive(Debug, Deserialize)]
struct TcDescribeRecordListResp {
    #[serde(rename = "RecordList", default)]
    record_list: Vec<TcRecordListItem>,
    #[serde(rename = "Error")]
    error: Option<TcError>,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = b >> 4;
        let lo = b & 0x0F;
        s.push(char::from(if hi < 10 { b'0' + hi } else { b'a' + (hi - 10) }));
        s.push(char::from(if lo < 10 { b'0' + lo } else { b'a' + (lo - 10) }));
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid HMAC-SHA256 key length"))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().into())
}

/// Computes the 4-stage Tencent Cloud API v3 **`TC3-HMAC-SHA256`** `Authorization` header:
/// 1. `CanonicalRequest` (`POST\n/\n\ncontent-type:...\nhost:...\n\ncontent-type;host\n{sha256(payload)}`)
/// 2. `StringToSign` (`TC3-HMAC-SHA256\n{timestamp}\n{YYYY-MM-DD}/{service}/tc3_request\n{sha256(CanonicalRequest)}`)
/// 3. 4-stage key derivation: `"TC3" + SecretKey` -> `Date` -> `service` -> `"tc3_request"` -> `signature`
pub fn build_tc3_authorization(
    secret_id: &str,
    secret_key: &str,
    host: &str,
    service: &str,
    timestamp_unix: i64,
    json_payload: &[u8],
) -> Result<(String, String)> {
    let dt = OffsetDateTime::from_unix_timestamp(timestamp_unix)
        .context("invalid unix timestamp for TC3-HMAC-SHA256")?;
    let utc_date = format!("{:04}-{:02}-{:02}", dt.year(), dt.month() as u8, dt.day());

    let hashed_payload = sha256_hex(json_payload);
    let canonical_request = format!(
        "POST\n/\n\ncontent-type:{TC_CONTENT_TYPE}\nhost:{host}\n\ncontent-type;host\n{hashed_payload}"
    );

    let credential_scope = format!("{utc_date}/{service}/tc3_request");
    let hashed_canonical = sha256_hex(canonical_request.as_bytes());
    let string_to_sign =
        format!("TC3-HMAC-SHA256\n{timestamp_unix}\n{credential_scope}\n{hashed_canonical}");

    let mut init_key = Vec::with_capacity(3 + secret_key.len());
    init_key.extend_from_slice(b"TC3");
    init_key.extend_from_slice(secret_key.as_bytes());

    let k_date = hmac_sha256(&init_key, utc_date.as_bytes())?;
    let k_service = hmac_sha256(&k_date, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"tc3_request")?;
    let sig_raw = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;
    let signature = hex_lower(&sig_raw);

    let auth_header = format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, SignedHeaders=content-type;host, Signature={signature}"
    );
    Ok((signature, auth_header))
}

impl TencentCloudProvider {
    pub fn new(secret_id: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self {
            client: default_client().clone(),
            endpoint: DEFAULT_TC_ENDPOINT.to_owned(),
            host: DEFAULT_TC_HOST.to_owned(),
            secret_id: secret_id.into(),
            secret_key: secret_key.into(),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Resolves Tencent Cloud DNSPod v3 credentials:
    /// - SecretId: `TENCENTCLOUD_SECRET_ID` -> `Tencent_SecretId`
    /// - SecretKey: `TENCENTCLOUD_SECRET_KEY` -> `Tencent_SecretKey`
    pub fn from_env(dns_env: &HashMap<String, String>) -> Result<Self> {
        let secret_id = require_dns_credential(
            "tencentcloud",
            dns_env,
            &["TENCENTCLOUD_SECRET_ID", "Tencent_SecretId"],
        )?;
        let secret_key = require_dns_credential(
            "tencentcloud",
            dns_env,
            &["TENCENTCLOUD_SECRET_KEY", "Tencent_SecretKey"],
        )?;
        Ok(Self::new(secret_id, secret_key))
    }

    async fn post_tc3<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        action: &'static str,
        payload: &Req,
    ) -> Result<Resp> {
        let body_bytes = serde_json::to_vec(payload)?;
        let ts = soga_common::ntp::now_secs() as i64;
        let (_, auth) = build_tc3_authorization(
            &self.secret_id,
            &self.secret_key,
            &self.host,
            TC_SERVICE,
            ts,
            &body_bytes,
        )?;

        let mut headers = HeaderMap::with_capacity(6);
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(TC_CONTENT_TYPE),
        );
        headers.insert(
            header::HOST,
            HeaderValue::from_str(&self.host).context("invalid TC3 Host header")?,
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&auth).context("invalid TC3 Authorization header")?,
        );
        headers.insert("X-TC-Action", HeaderValue::from_static(action));
        headers.insert("X-TC-Version", HeaderValue::from_static(TC_VERSION));
        headers.insert(
            "X-TC-Timestamp",
            HeaderValue::from_str(&ts.to_string()).expect("numeric timestamp"),
        );

        let req = self
            .client
            .post(&self.endpoint)
            .headers(headers)
            .body(body_bytes);
        let resp = send_checked(req).await?;
        let raw = resp.bytes().await?;
        let env: TcEnvelope<Resp> = serde_json::from_slice(&raw)
            .with_context(|| format!("failed to parse TencentCloud {action} JSON"))?;
        Ok(env.response)
    }

    async fn find_record_id_by_value(
        &self,
        domain: &str,
        subdomain: &str,
        value: &str,
    ) -> Result<Option<u64>> {
        let resp: TcDescribeRecordListResp = self
            .post_tc3(
                "DescribeRecordList",
                &TcDescribeRecordListReq {
                    domain,
                    subdomain,
                    record_type: "TXT",
                },
            )
            .await?;
        if let Some(err) = resp.error {
            if err.code.contains("ResourceNotFound") {
                return Ok(None);
            }
            bail!(
                "TencentCloud DescribeRecordList error {}: {}",
                err.code,
                err.message
            );
        }
        Ok(resp
            .record_list
            .into_iter()
            .find(|item| item.value.trim_matches('"') == value)
            .map(|item| item.record_id))
    }
}

impl DnsProvider for TencentCloudProvider {
    fn name(&self) -> &'static str {
        "tencentcloud"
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

            let resp: TcCreateRecordResp = self
                .post_tc3(
                    "CreateRecord",
                    &TcCreateRecordReq {
                        domain: root_domain,
                        sub_domain: sub,
                        record_type: "TXT",
                        record_line: "默认",
                        value,
                        ttl: 600,
                    },
                )
                .await?;

            if let Some(err) = resp.error {
                bail!(
                    "TencentCloud CreateRecord error {}: {}",
                    err.code,
                    err.message
                );
            }
            let record_id = resp
                .record_id
                .ok_or_else(|| anyhow::anyhow!("TencentCloud CreateRecord missing RecordId"))?;

            Ok(
                DnsRecordHandle::new(clean_fqdn, root_domain, sub, value)
                    .with_record_id(record_id.to_string()),
            )
        })
    }

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let record_id: u64 = match handle
                .record_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
            {
                Some(id) => id,
                None => {
                    let Some(found) = self
                        .find_record_id_by_value(
                            &handle.root_domain,
                            &handle.sub_domain,
                            &handle.value,
                        )
                        .await?
                    else {
                        return Ok(());
                    };
                    found
                }
            };

            let resp: TcDeleteRecordResp = self
                .post_tc3(
                    "DeleteRecord",
                    &TcDeleteRecordReq {
                        domain: &handle.root_domain,
                        record_id,
                    },
                )
                .await?;

            if let Some(err) = resp.error {
                bail!(
                    "TencentCloud DeleteRecord error {}: {}",
                    err.code,
                    err.message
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
    fn test_tencentcloud_official_tc3_hmac_sha256_4_stage_vector() {
        assert_eq!(DEFAULT_TC_ENDPOINT, "https://dnspod.tencentcloudapi.com");

        // Vector 1: Known plaintext credentials & CVM DescribeInstances JSON payload (2019-02-25 UTC)
        let secret_id = "AKIDz8krbsJ5yKBZQpn74WFkmLPx3gnPhESA";
        let secret_key = "Gu5t9xGARNpq86cd98joQYCN3Cozk1qA";
        let payload = br#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#;
        let (sig, auth) = build_tc3_authorization(
            secret_id,
            secret_key,
            "cvm.tencentcloudapi.com",
            "cvm",
            1_551_113_065,
            payload,
        )
        .unwrap();

        assert_eq!(
            sig,
            "8571a3fd5c5a24cb2b8e10509e02add887e49e59370eed066496522e687e8f6b"
        );
        assert_eq!(
            auth,
            "TC3-HMAC-SHA256 Credential=AKIDz8krbsJ5yKBZQpn74WFkmLPx3gnPhESA/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host, Signature=8571a3fd5c5a24cb2b8e10509e02add887e49e59370eed066496522e687e8f6b"
        );

        // Vector 2: Deterministic DNSPod CreateRecord TXT payload against dnspod.tencentcloudapi.com (2023-11-14 UTC)
        let dnspod_payload = "{\"Domain\":\"example.com\",\"SubDomain\":\"_acme-challenge\",\"RecordType\":\"TXT\",\"RecordLine\":\"默认\",\"Value\":\"acme-val-123\",\"TTL\":600}".as_bytes();
        let (sig2, auth2) = build_tc3_authorization(
            secret_id,
            secret_key,
            DEFAULT_TC_HOST,
            TC_SERVICE,
            1_700_000_000,
            dnspod_payload,
        )
        .unwrap();
        assert_eq!(
            sig2,
            "fd5bba621edc4396f313c91a488508df3de2448350e532894adb9039512af657"
        );
        assert_eq!(
            auth2,
            "TC3-HMAC-SHA256 Credential=AKIDz8krbsJ5yKBZQpn74WFkmLPx3gnPhESA/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host, Signature=fd5bba621edc4396f313c91a488508df3de2448350e532894adb9039512af657"
        );
    }
}
