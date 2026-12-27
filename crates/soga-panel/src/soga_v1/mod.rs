pub mod user;

use std::sync::Arc;

use anyhow::{Result, anyhow};
use http::{HeaderMap, HeaderValue};
use reqwest::Client;
use soga_common::http::{fetch_with_etag, post_json};
use soga_config::{Conf, ServerType};
use url::Url;

use crate::soga_v1::user::{
    SogaV1AliveIpPayload, SogaV1AuditLogPayload, SogaV1StatusPayload, SogaV1TrafficPayload,
    UsagePair, check_post_response, parse_full_pull,
};
use crate::{
    NodeEtagCaches, NodeStatusReport, PanelData, SubmitBatch, join_panel_endpoint,
    validate_webapi_base,
};

/// Native `soga-v1` RESTful WebAPI client supporting all **9/9** `ServerType` protocols.
#[derive(Clone, Debug)]
pub struct SogaV1Panel {
    client: Client,
    base_url: Url,
    webapi_key: String,
    mieru_force_user_hint: bool,
    etags: NodeEtagCaches,
}

impl SogaV1Panel {
    pub fn new(conf: &Conf) -> Result<Self> {
        let (client, base_url, webapi_key) = validate_webapi_base(conf)?;
        Ok(Self {
            client,
            base_url,
            webapi_key,
            mieru_force_user_hint: conf.fallback.mieru_force_user_hint,
            etags: NodeEtagCaches::new(),
        })
    }

    pub const fn supports_protocol(_server_type: ServerType) -> bool {
        true
    }

    /// Exact 9-protocol `node-type` header mapping.
    pub const fn node_type_header(server_type: ServerType) -> &'static str {
        match server_type {
            ServerType::Vmess => "vmess",
            ServerType::Vless => "vless",
            ServerType::Trojan => "trojan",
            ServerType::Ss => "shadowsocks",
            ServerType::Ssr => "shadowsocksr",
            ServerType::Hysteria => "hysteria",
            ServerType::Anytls => "anytls",
            ServerType::Mieru => "mieru",
            ServerType::Socks => "socks",
        }
    }

    pub(crate) fn endpoint_url(&self, action: &str) -> Result<Url> {
        join_panel_endpoint(&self.base_url, &format!("api/v1/{action}"))
    }

    fn build_headers(&self, node_id: u32, server_type: ServerType) -> Result<HeaderMap> {
        let mut headers = HeaderMap::with_capacity(3);
        headers.insert("api-key", HeaderValue::from_str(&self.webapi_key)?);
        headers.insert("node-id", HeaderValue::from_str(&node_id.to_string())?);
        headers.insert(
            "node-type",
            HeaderValue::from_static(Self::node_type_header(server_type)),
        );
        Ok(headers)
    }

    async fn get_cached(
        &self,
        node_id: u32,
        server_type: ServerType,
        action: &str,
    ) -> Result<Arc<[u8]>> {
        let url = self.endpoint_url(action)?;
        let headers = self.build_headers(node_id, server_type)?;
        let cache = self.etags.for_node(node_id, server_type);
        let (body, _) = fetch_with_etag(&self.client, url.as_str(), Some(headers), &cache).await?;
        Ok(body)
    }

    pub async fn pull(&self, node_id: u32, server_type: ServerType) -> Result<PanelData> {
        let (node_bytes, users_bytes, rules_bytes, whitelist_bytes) = tokio::try_join!(
            async {
                self.get_cached(node_id, server_type, "node")
                    .await
                    .map_err(|e| anyhow!("node: {e}"))
            },
            async {
                self.get_cached(node_id, server_type, "users")
                    .await
                    .map_err(|e| anyhow!("users: {e}"))
            },
            async {
                self.get_cached(node_id, server_type, "audit_rules")
                    .await
                    .map_err(|e| anyhow!("audit_rules: {e}"))
            },
            async {
                self.get_cached(node_id, server_type, "white_list")
                    .await
                    .map_err(|e| anyhow!("white_list: {e}"))
            },
        )?;

        parse_full_pull(
            server_type,
            self.mieru_force_user_hint,
            &node_bytes,
            &users_bytes,
            &rules_bytes,
            &whitelist_bytes,
        )
    }

    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        if !batch.traffic.is_empty() {
            let url = self.endpoint_url("traffic")?;
            let headers = self.build_headers(node_id, server_type)?;
            let payload: Vec<SogaV1TrafficPayload> = batch
                .traffic
                .iter()
                .map(|r| SogaV1TrafficPayload {
                    id: r.user_id,
                    u: r.up,
                    d: r.down,
                })
                .collect();
            let resp = post_json(&self.client, url.as_str(), Some(headers), &payload).await?;
            check_post_response(&resp)?;
        }

        if !batch.alive_ips.is_empty() {
            let url = self.endpoint_url("alive_ip")?;
            let headers = self.build_headers(node_id, server_type)?;
            let payload: Vec<SogaV1AliveIpPayload<'_>> = batch
                .alive_ips
                .iter()
                .map(|r| SogaV1AliveIpPayload {
                    id: r.user_id,
                    ips: &r.ips,
                })
                .collect();
            let resp = post_json(&self.client, url.as_str(), Some(headers), &payload).await?;
            check_post_response(&resp)?;
        }

        if !batch.audit_logs.is_empty() {
            let url = self.endpoint_url("audit_log")?;
            let headers = self.build_headers(node_id, server_type)?;
            let payload: Vec<SogaV1AuditLogPayload> = batch
                .audit_logs
                .iter()
                .map(|r| SogaV1AuditLogPayload {
                    user_id: r.user_id,
                    audit_id: r.audit_id,
                })
                .collect();
            let resp = post_json(&self.client, url.as_str(), Some(headers), &payload).await?;
            check_post_response(&resp)?;
        }

        Ok(())
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        status: &NodeStatusReport,
    ) -> Result<()> {
        let url = self.endpoint_url("status")?;
        let headers = self.build_headers(node_id, server_type)?;
        let payload = SogaV1StatusPayload {
            cpu: status.cpu,
            mem: UsagePair {
                total: status.mem_total,
                used: status.mem_used,
            },
            swap: UsagePair {
                total: status.swap_total,
                used: status.swap_used,
            },
            disk: UsagePair {
                total: status.disk_total,
                used: status.disk_used,
            },
            uptime: status.uptime,
        };
        let resp = post_json(&self.client, url.as_str(), Some(headers), &payload)
            .await
            .map_err(|e| anyhow!("status: {e}"))?;
        check_post_response(&resp).map_err(|e| anyhow!("status: {e}"))?;
        Ok(())
    }
}
