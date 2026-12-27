pub mod user;

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use indexmap::IndexMap;
use reqwest::Client;
use soga_common::http::{fetch_with_etag, post_json};
use soga_config::{Conf, ServerType};
use url::Url;

use crate::v2board::user::parse_config_and_users;
use crate::{
    NodeEtagCaches, NodeStatusReport, PanelData, SubmitBatch, join_panel_endpoint,
    validate_webapi_base,
};

/// Classic V2Board UniProxy WebAPI client supporting **3/9** protocols (`vmess`, `trojan`, `ss`).
#[derive(Clone, Debug)]
pub struct V2boardPanel {
    client: Client,
    base_url: Url,
    webapi_key: String,
    etags: NodeEtagCaches,
}

impl V2boardPanel {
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
            ServerType::Vmess | ServerType::Trojan | ServerType::Ss
        )
    }

    /// Strict 3-protocol `node_type` mapping.
    pub fn node_type_param(server_type: ServerType) -> Result<&'static str> {
        match server_type {
            ServerType::Vmess => Ok("v2ray"),
            ServerType::Trojan => Ok("trojan"),
            ServerType::Ss => Ok("shadowsocks"),
            other => bail!("v2board does not support {}", other),
        }
    }

    pub(crate) fn build_url(
        &self,
        node_id: u32,
        server_type: ServerType,
        action: &str,
    ) -> Result<Url> {
        let node_type = Self::node_type_param(server_type)?;
        let mut url = join_panel_endpoint(
            &self.base_url,
            &format!("api/v1/server/UniProxy/{action}"),
        )?;
        url.query_pairs_mut()
            .append_pair("token", &self.webapi_key)
            .append_pair("node_id", &node_id.to_string())
            .append_pair("node_type", node_type);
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

        parse_config_and_users(server_type, &config_bytes, &users_bytes)
    }

    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        let _ = Self::node_type_param(server_type)?;

        if !batch.traffic.is_empty() {
            let url = self.build_url(node_id, server_type, "push")?;
            let mut payload: IndexMap<String, [u64; 2]> =
                IndexMap::with_capacity(batch.traffic.len());
            for rec in &batch.traffic {
                payload.insert(rec.user_id.to_string(), [rec.up, rec.down]);
            }
            let _ = post_json(&self.client, url.as_str(), None, &payload).await?;
        }

        if !batch.alive_ips.is_empty() {
            let url = self.build_url(node_id, server_type, "alive")?;
            let mut payload: IndexMap<String, Vec<String>> =
                IndexMap::with_capacity(batch.alive_ips.len());
            for rec in &batch.alive_ips {
                payload.insert(rec.user_id.to_string(), rec.ips.clone());
            }
            let _ = post_json(&self.client, url.as_str(), None, &payload).await?;
        }

        Ok(())
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        _status: &NodeStatusReport,
    ) -> Result<()> {
        let _ = (node_id, Self::node_type_param(server_type)?);
        Ok(())
    }
}
