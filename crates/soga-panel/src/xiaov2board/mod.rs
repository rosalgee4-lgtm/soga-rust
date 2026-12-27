pub mod user;

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use indexmap::IndexMap;
use reqwest::Client;
use soga_common::http::{fetch_with_etag, post_json};
use soga_config::{Conf, ServerType};
use url::Url;

use crate::xiaov2board::user::parse_config_and_users;
use crate::{
    NodeEtagCaches, NodeStatusReport, PanelData, SubmitBatch, join_panel_endpoint,
    validate_webapi_base,
};

/// XiaoV2Board WebAPI client supporting **6/9** protocols and `sub_type=v2node` hybrid routing.
#[derive(Clone, Debug)]
pub struct Xiaov2boardPanel {
    client: Client,
    base_url: Url,
    webapi_key: String,
    is_v2node: bool,
    etags: NodeEtagCaches,
}

impl Xiaov2boardPanel {
    pub fn new(conf: &Conf) -> Result<Self> {
        let (client, base_url, webapi_key) = validate_webapi_base(conf)?;
        let is_v2node = conf.panel.sub_type.trim().eq_ignore_ascii_case("v2node");
        Ok(Self {
            client,
            base_url,
            webapi_key,
            is_v2node,
            etags: NodeEtagCaches::new(),
        })
    }

    pub const fn is_v2node(&self) -> bool {
        self.is_v2node
    }

    pub const fn supports_protocol(server_type: ServerType) -> bool {
        matches!(
            server_type,
            ServerType::Vmess
                | ServerType::Vless
                | ServerType::Trojan
                | ServerType::Ss
                | ServerType::Hysteria
                | ServerType::Anytls
        )
    }

    /// Validate the 6-protocol whitelist and return the query `node_type`.
    pub fn node_type_param(&self, server_type: ServerType) -> Result<&'static str> {
        let standard = match server_type {
            ServerType::Vmess => "v2ray",
            ServerType::Vless => "vless",
            ServerType::Trojan => "trojan",
            ServerType::Ss => "shadowsocks",
            ServerType::Hysteria => "hysteria",
            ServerType::Anytls => "anytls",
            ServerType::Ssr | ServerType::Mieru | ServerType::Socks => {
                bail!("xiaov2board does not support {}", server_type)
            }
        };
        if self.is_v2node {
            Ok("v2node")
        } else {
            Ok(standard)
        }
    }

    pub fn build_url(&self, node_id: u32, server_type: ServerType, action: &str) -> Result<Url> {
        let node_type = self.node_type_param(server_type)?;
        let path = if self.is_v2node && action == "config" {
            "api/v2/server/config".to_owned()
        } else {
            format!("api/v1/server/UniProxy/{action}")
        };
        let mut url = join_panel_endpoint(&self.base_url, &path)?;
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
        let _ = self.node_type_param(server_type)?;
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

        parse_config_and_users(server_type, self.is_v2node, &config_bytes, &users_bytes)
    }

    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        let _ = self.node_type_param(server_type)?;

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
            if let Err(err) = post_json(&self.client, url.as_str(), None, &payload).await {
                tracing::debug!("[{node_id}] push alive ips failed: {err}");
            }
        }

        Ok(())
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        _status: &NodeStatusReport,
    ) -> Result<()> {
        let _ = (node_id, self.node_type_param(server_type)?);
        Ok(())
    }
}
