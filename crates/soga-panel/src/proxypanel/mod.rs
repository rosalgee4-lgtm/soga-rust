pub mod rules;
pub mod user;

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use http::{HeaderMap, HeaderValue};
use reqwest::Client;
use soga_common::http::{fetch_with_etag, post_json};
use soga_config::{Conf, ServerType};
use url::Url;

use crate::proxypanel::user::{
    ProxyPanelOnlineItem, ProxyPanelStatusPayload, ProxyPanelTrafficItem, ProxyPanelTriggerItem,
    check_proxypanel_post, parse_full_pull,
};
use crate::{
    NodeEtagCaches, NodeStatusReport, PanelData, SubmitBatch, join_panel_endpoint,
    validate_webapi_base,
};

/// ProxyPanel / VNetPanel WebAPI client supporting **3/9** protocols (`vmess`, `trojan`, single-port `ssr`).
#[derive(Clone, Debug)]
pub struct ProxypanelPanel {
    client: Client,
    base_url: Url,
    webapi_key: String,
    etags: NodeEtagCaches,
}

impl ProxypanelPanel {
    pub fn new(conf: &Conf) -> Result<Self> {
        let (client, base_url, webapi_key) = validate_webapi_base(conf)?;
        Ok(Self {
            client,
            base_url,
            webapi_key,
            etags: NodeEtagCaches::new(),
        })
    }

    pub const fn supports_protocol(server_type: ServerType) -> bool {
        matches!(
            server_type,
            ServerType::Vmess | ServerType::Trojan | ServerType::Ssr
        )
    }

    /// Exact 3-protocol REST path prefix mapping.
    pub fn api_prefix(server_type: ServerType) -> Result<&'static str> {
        match server_type {
            ServerType::Vmess => Ok("api/v2ray/v1"),
            ServerType::Trojan => Ok("api/trojan/v1"),
            ServerType::Ssr => Ok("api/vnet/v2"),
            other => bail!("proxypanel does not support {}", other),
        }
    }

    pub fn build_url(&self, node_id: u32, server_type: ServerType, action: &str) -> Result<Url> {
        let prefix = Self::api_prefix(server_type)?;
        join_panel_endpoint(&self.base_url, &format!("{prefix}/{action}/{node_id}"))
    }

    fn build_headers(&self) -> Result<HeaderMap> {
        let ts = soga_common::ntp::now_secs().to_string();
        let mut headers = HeaderMap::with_capacity(2);
        headers.insert("key", HeaderValue::from_str(&self.webapi_key)?);
        headers.insert("timestamp", HeaderValue::from_str(&ts)?);
        Ok(headers)
    }

    async fn get_cached(
        &self,
        node_id: u32,
        server_type: ServerType,
        action: &str,
    ) -> Result<Arc<[u8]>> {
        let url = self.build_url(node_id, server_type, action)?;
        let headers = self.build_headers()?;
        let cache = self.etags.for_node(node_id, server_type);
        let (body, _) = fetch_with_etag(&self.client, url.as_str(), Some(headers), &cache).await?;
        Ok(body)
    }

    pub async fn pull(&self, node_id: u32, server_type: ServerType) -> Result<PanelData> {
        let _ = Self::api_prefix(server_type)?;

        let (node_bytes, users_bytes, rules_bytes) = tokio::try_join!(
            async {
                self.get_cached(node_id, server_type, "node")
                    .await
                    .map_err(|e| anyhow!("node: {e}"))
            },
            async {
                self.get_cached(node_id, server_type, "userList")
                    .await
                    .map_err(|e| anyhow!("userList: {e}"))
            },
            async {
                self.get_cached(node_id, server_type, "nodeRule")
                    .await
                    .map_err(|e| anyhow!("nodeRule: {e}"))
            },
        )?;

        parse_full_pull(server_type, &node_bytes, &users_bytes, &rules_bytes)
    }

    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        let _ = Self::api_prefix(server_type)?;

        if !batch.traffic.is_empty() {
            let url = self.build_url(node_id, server_type, "userTraffic")?;
            let headers = self.build_headers()?;
            let payload: Vec<ProxyPanelTrafficItem> = batch
                .traffic
                .iter()
                .map(|r| ProxyPanelTrafficItem {
                    uid: r.user_id,
                    upload: r.up,
                    download: r.down,
                })
                .collect();
            let resp = post_json(&self.client, url.as_str(), Some(headers), &payload).await?;
            check_proxypanel_post(&resp)?;
        }

        if !batch.alive_ips.is_empty() {
            let mut items = Vec::new();
            for rec in &batch.alive_ips {
                for ip in &rec.ips {
                    items.push(ProxyPanelOnlineItem {
                        uid: rec.user_id,
                        ip: ip.as_str(),
                    });
                }
            }
            if !items.is_empty() {
                let url = self.build_url(node_id, server_type, "nodeOnline")?;
                let headers = self.build_headers()?;
                let resp = post_json(&self.client, url.as_str(), Some(headers), &items).await?;
                check_proxypanel_post(&resp)?;
            }
        }

        if !batch.audit_logs.is_empty() {
            let url = self.build_url(node_id, server_type, "trigger")?;
            for r in &batch.audit_logs {
                let headers = self.build_headers()?;
                let payload = ProxyPanelTriggerItem {
                    uid: r.user_id,
                    rule_id: r.audit_id,
                    reason: "无",
                };
                let resp = post_json(&self.client, url.as_str(), Some(headers), &payload).await?;
                check_proxypanel_post(&resp)?;
            }
        }

        Ok(())
    }

    /// Format ProxyPanel `nodeStatus` payload with 2-decimal percentages and
    /// `"{tx_gb:.2}GB↑ {rx_gb:.2}GB↓"` network summary ( L1384).
    pub fn format_status_payload(status: &NodeStatusReport) -> ProxyPanelStatusPayload {
        const GB: f64 = 1024.0 * 1024.0 * 1024.0;
        let mem_pct = (status.mem_used as f64 / status.mem_total.max(1) as f64) * 100.0;
        let disk_pct = (status.disk_used as f64 / status.disk_total.max(1) as f64) * 100.0;
        let tx_gb = status.net_out_bytes as f64 / GB;
        let rx_gb = status.net_in_bytes as f64 / GB;

        ProxyPanelStatusPayload {
            cpu: format!("{:.2}%", status.cpu),
            mem: format!("{:.2}%", mem_pct),
            net: format!("{tx_gb:.2}GB↑ {rx_gb:.2}GB↓"),
            disk: format!("{:.2}%", disk_pct),
            uptime: status.uptime,
        }
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        status: &NodeStatusReport,
    ) -> Result<()> {
        let url = self.build_url(node_id, server_type, "nodeStatus")?;
        let headers = self.build_headers()?;
        let payload = Self::format_status_payload(status);
        let resp = post_json(&self.client, url.as_str(), Some(headers), &payload)
            .await
            .map_err(|e| anyhow!("nodeStatus: {e}"))?;
        check_proxypanel_post(&resp).map_err(|e| anyhow!("nodeStatus: {e}"))?;
        Ok(())
    }
}
