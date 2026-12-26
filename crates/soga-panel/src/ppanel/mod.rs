pub mod user;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use reqwest::Client;
use soga_common::http::{fetch_with_etag, post_json};
use soga_config::{Conf, ServerType};
use url::Url;

use crate::ppanel::user::{
    PpanelOnlineItem, PpanelOnlinePayload, PpanelPushPayload, PpanelStatusPayload,
    PpanelTrafficItem, check_ppanel_post, parse_full_pull,
};
use crate::{NodeEtagCaches, NodeStatusReport, PanelData, SubmitBatch, validate_webapi_base};

/// PPanel v3.1.0 hybrid `/v2/server/{id}` + `/v1/server/*` WebAPI client supporting **8/9** protocols.
#[derive(Clone, Debug)]
pub struct PpanelPanel {
    client: Client,
    base_url: Url,
    webapi_key: String,
    mieru_force_user_hint: bool,
    etags: NodeEtagCaches,
}

impl PpanelPanel {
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

    pub const fn supports_protocol(server_type: ServerType) -> bool {
        !matches!(server_type, ServerType::Socks)
    }

    /// Exact 8-protocol `protocol` query parameter mapping.
    /// Note: `Hysteria` maps to `"hysteria2"` (with trailing `2`), and `Socks` is rejected.
    pub fn protocol_param(server_type: ServerType) -> Result<&'static str> {
        match server_type {
            ServerType::Vmess => Ok("vmess"),
            ServerType::Vless => Ok("vless"),
            ServerType::Trojan => Ok("trojan"),
            ServerType::Ss => Ok("shadowsocks"),
            ServerType::Ssr => Ok("shadowsocksr"),
            ServerType::Hysteria => Ok("hysteria2"),
            ServerType::Anytls => Ok("anytls"),
            ServerType::Mieru => Ok("mieru"),
            ServerType::Socks => bail!("ppanel does not support socks"),
        }
    }

    /// `GET {webapi_url}v2/server/{node_id}?secret_key={webapi_key}`.
    pub fn build_v2_config_url(&self, node_id: u32, server_type: ServerType) -> Result<Url> {
        let _ = Self::protocol_param(server_type)?;
        let mut url = self.base_url.join(&format!("v2/server/{node_id}"))?;
        url.query_pairs_mut()
            .append_pair("secret_key", &self.webapi_key);
        Ok(url)
    }

    /// `{webapi_url}v1/server/{action}?protocol={proto}&server_id={node_id}&secret_key={key}`.
    pub fn build_v1_url(&self, node_id: u32, server_type: ServerType, action: &str) -> Result<Url> {
        let proto = Self::protocol_param(server_type)?;
        let mut url = self.base_url.join(&format!("v1/server/{action}"))?;
        url.query_pairs_mut()
            .append_pair("protocol", proto)
            .append_pair("server_id", &node_id.to_string())
            .append_pair("secret_key", &self.webapi_key);
        Ok(url)
    }

    async fn get_cached(&self, node_id: u32, server_type: ServerType, url: Url) -> Result<Arc<[u8]>> {
        let cache = self.etags.for_node(node_id, server_type);
        let (body, _) = fetch_with_etag(&self.client, url.as_str(), None, &cache).await?;
        Ok(body)
    }

    pub async fn pull(&self, node_id: u32, server_type: ServerType) -> Result<PanelData> {
        let proto = Self::protocol_param(server_type)?;
        let config_url = self.build_v2_config_url(node_id, server_type)?;
        let users_url = self.build_v1_url(node_id, server_type, "user")?;

        let (config_bytes, users_bytes) = tokio::try_join!(
            async {
                self.get_cached(node_id, server_type, config_url)
                    .await
                    .map_err(|e| anyhow!("config: {e}"))
            },
            async {
                self.get_cached(node_id, server_type, users_url)
                    .await
                    .map_err(|e| anyhow!("user: {e}"))
            },
        )?;

        parse_full_pull(
            server_type,
            proto,
            self.mieru_force_user_hint,
            &config_bytes,
            &users_bytes,
        )
    }

    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        let _ = Self::protocol_param(server_type)?;

        if !batch.traffic.is_empty() {
            let url = self.build_v1_url(node_id, server_type, "push")?;
            let payload = PpanelPushPayload {
                traffic: batch
                    .traffic
                    .iter()
                    .map(|r| PpanelTrafficItem {
                        uid: r.user_id,
                        upload: r.up,
                        download: r.down,
                    })
                    .collect(),
            };
            let resp = post_json(&self.client, url.as_str(), None, &payload).await?;
            check_ppanel_post(&resp)?;
        }

        if !batch.alive_ips.is_empty() {
            let url = self.build_v1_url(node_id, server_type, "online")?;
            let payload = PpanelOnlinePayload {
                users: batch
                    .alive_ips
                    .iter()
                    .map(|r| PpanelOnlineItem {
                        uid: r.user_id,
                        ip: &r.ips,
                    })
                    .collect(),
            };
            let resp = post_json(&self.client, url.as_str(), None, &payload).await?;
            check_ppanel_post(&resp)?;
        }

        Ok(())
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        status: &NodeStatusReport,
    ) -> Result<()> {
        let url = self.build_v1_url(node_id, server_type, "status")?;
        let mem_pct = (status.mem_used as f64 / status.mem_total.max(1) as f64) * 100.0;
        let disk_pct = (status.disk_used as f64 / status.disk_total.max(1) as f64) * 100.0;
        let updated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let payload = PpanelStatusPayload {
            cpu: status.cpu,
            mem: mem_pct,
            disk: disk_pct,
            updated_at,
        };
        let resp = post_json(&self.client, url.as_str(), None, &payload)
            .await
            .map_err(|e| anyhow!("status: {e}"))?;
        check_ppanel_post(&resp).map_err(|e| anyhow!("status: {e}"))?;
        Ok(())
    }
}
