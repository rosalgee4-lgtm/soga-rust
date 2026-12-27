pub mod user;

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use reqwest::Client;
use soga_common::http::{fetch_with_etag, post_json};
use soga_config::{Conf, ServerType};
use url::Url;

use crate::v2raysocks::user::{
    V2raysocksOnlineItem, V2raysocksStatusPayload, V2raysocksTrafficItem, parse_full_pull,
};
use crate::{
    NodeEtagCaches, NodeStatusReport, PanelData, SubmitBatch, join_panel_endpoint,
    validate_webapi_base,
};

/// WHMCS V2RaySocks addon WebAPI client supporting **4/9** protocols (`vmess`, `vless`, `trojan`, `ss`).
#[derive(Clone, Debug)]
pub struct V2raysocksPanel {
    client: Client,
    base_url: Url,
    webapi_key: String,
    etags: NodeEtagCaches,
}

impl V2raysocksPanel {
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
            ServerType::Vmess | ServerType::Vless | ServerType::Trojan | ServerType::Ss
        )
    }

    /// Map [`ServerType`] to V2RaySocks `node_type` query parameter.
    /// Note: `Vmess` and `Vless` both map to `"v2ray"`.
    pub fn node_type_param(server_type: ServerType) -> Result<&'static str> {
        match server_type {
            ServerType::Vmess | ServerType::Vless => Ok("v2ray"),
            ServerType::Trojan => Ok("trojan"),
            ServerType::Ss => Ok("shadowsocks"),
            other => bail!("v2raysocks does not support {}", other),
        }
    }

    pub fn build_url(&self, node_id: u32, server_type: ServerType, action: &str) -> Result<Url> {
        let node_type = Self::node_type_param(server_type)?;
        let mut url = join_panel_endpoint(
            &self.base_url,
            "modules/addons/v2raysocks_nodes/web_api.php/",
        )?;
        url.query_pairs_mut()
            .append_pair("token", &self.webapi_key)
            .append_pair("node_id", &node_id.to_string())
            .append_pair("node_type", node_type)
            .append_pair("act", action);
        Ok(url)
    }

    async fn get_cached(
        &self,
        node_id: u32,
        server_type: ServerType,
        action: &str,
    ) -> Result<Arc<[u8]>> {
        let url = self.build_url(node_id, server_type, action)?;
        let cache = self.etags.for_node(node_id, server_type);
        let (body, _) = fetch_with_etag(&self.client, url.as_str(), None, &cache).await?;
        Ok(body)
    }

    pub async fn pull(&self, node_id: u32, server_type: ServerType) -> Result<PanelData> {
        let _ = Self::node_type_param(server_type)?;
        // Verified (req_orig.jsonl) and soga_panel__v2raysocks pull ( L9169): act=user (singular).
        let (config_bytes, users_bytes) = tokio::try_join!(
            async {
                self.get_cached(node_id, server_type, "config")
                    .await
                    .map_err(|e| anyhow!("config: {e}"))
            },
            async {
                self.get_cached(node_id, server_type, "user")
                    .await
                    .map_err(|e| anyhow!("user: {e}"))
            },
        )?;

        parse_full_pull(server_type, &config_bytes, &users_bytes)
    }

    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        let _ = Self::node_type_param(server_type)?;

        if !batch.traffic.is_empty() {
            let url = self.build_url(node_id, server_type, "submit")?;
            let payload: Vec<V2raysocksTrafficItem> = batch
                .traffic
                .iter()
                .map(|r| V2raysocksTrafficItem {
                    uid: r.user_id,
                    u: r.up,
                    d: r.down,
                })
                .collect();
            let _ = post_json(&self.client, url.as_str(), None, &payload)
                .await
                .map_err(|e| anyhow!("submit: {e}"))?;
        }

        if !batch.alive_ips.is_empty() {
            let mut items = Vec::new();
            for rec in &batch.alive_ips {
                for ip in &rec.ips {
                    items.push(V2raysocksOnlineItem {
                        uid: rec.user_id,
                        ip: ip.as_str(),
                    });
                }
            }
            if !items.is_empty() {
                let url = self.build_url(node_id, server_type, "onlineusers")?;
                let _ = post_json(&self.client, url.as_str(), None, &items)
                    .await
                    .map_err(|e| anyhow!("onlineusers: {e}"))?;
            }
        }

        // Verified (..): v2raysocks submits only `submit` and `onlineusers` (no `illegal`).

        Ok(())
    }

    /// Format V2RaySocks `nodestatus` payload with 0-decimal percentages and empty `net: ""`
    pub fn format_status_payload(status: &NodeStatusReport) -> V2raysocksStatusPayload {
        let mem_pct = (status.mem_used as f64 / status.mem_total.max(1) as f64) * 100.0;
        let disk_pct = (status.disk_used as f64 / status.disk_total.max(1) as f64) * 100.0;
        V2raysocksStatusPayload {
            cpu: format!("{:.0}%", status.cpu),
            mem: format!("{:.0}%", mem_pct),
            net: String::new(),
            disk: format!("{:.0}%", disk_pct),
            uptime: status.uptime,
        }
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        status: &NodeStatusReport,
    ) -> Result<()> {
        let url = self.build_url(node_id, server_type, "nodestatus")?;
        let payload = Self::format_status_payload(status);
        let _ = post_json(&self.client, url.as_str(), None, &payload)
            .await
            .map_err(|e| anyhow!("nodestatus: {e}"))?;
        Ok(())
    }
}
