use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soga_common::http::{fetch_with_etag, post_json};
use soga_config::{Conf, ServerType};
use url::Url;

use crate::serde_util::{de_f64, de_i64, de_opt_u32, de_str, normalize_detect_list_rule};
use crate::sspanel::node::{
    check_sspanel_protocol, find_valid_ssr_carrier, has_sspanel_inside_port_override,
    parse_sspanel_node,
};
use crate::sspanel::user::{RawSspanelUser, convert_sspanel_users, expand_mu_obfs_host};
use crate::{
    NodeEtagCaches, NodeStatusReport, PanelAuditRule, PanelData, SubmitBatch, validate_webapi_base,
};

#[derive(Debug, Deserialize)]
struct ModMuEnvelope {
    #[serde(deserialize_with = "de_i64")]
    ret: i64,
    #[serde(default, deserialize_with = "de_str")]
    msg: String,
    #[serde(default)]
    data: Value,
}

fn unwrap_mod_mu<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    let env: ModMuEnvelope = serde_json::from_slice(bytes)?;
    if env.ret != 1 {
        let detail = if !env.msg.trim().is_empty() {
            env.msg
        } else if let Some(s) = env.data.as_str() {
            s.to_owned()
        } else {
            env.data.to_string()
        };
        bail!("ret {}: {}", env.ret, detail);
    }
    if env.data.is_null() {
        bail!("missing data");
    }
    Ok(serde_json::from_value(env.data)?)
}

fn check_mod_mu_post(bytes: &[u8]) -> Result<()> {
    let env: ModMuEnvelope = serde_json::from_slice(bytes)?;
    if env.ret != 1 {
        let detail = if !env.msg.trim().is_empty() {
            env.msg
        } else if let Some(s) = env.data.as_str() {
            s.to_owned()
        } else {
            String::new()
        };
        bail!("ret {}: {}", env.ret, detail);
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ModMuNodeInfo {
    #[serde(deserialize_with = "de_str")]
    server: String,
    custom_config: Option<Value>,
    #[serde(deserialize_with = "de_f64")]
    node_speedlimit: f64,
    #[serde(deserialize_with = "de_f64")]
    traffic_rate: f64,
    #[serde(deserialize_with = "de_i64")]
    sort: i64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ModMuDetectRule {
    #[serde(deserialize_with = "de_opt_u32")]
    id: Option<u32>,
    #[serde(deserialize_with = "de_str")]
    regex: String,
    #[serde(rename = "type", deserialize_with = "de_i64")]
    rule_type: i64,
}

#[derive(Debug, Serialize)]
struct ModMuDataWrapper<T> {
    data: Vec<T>,
}

#[derive(Debug, Serialize)]
struct ModMuTrafficItem {
    user_id: u32,
    u: u64,
    d: u64,
}

#[derive(Debug, Serialize)]
struct ModMuAliveIpItem<'a> {
    ip: &'a str,
    user_id: u32,
}

#[derive(Debug, Serialize)]
struct ModMuDetectLogItem {
    list_id: u32,
    user_id: u32,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct ModMuNodeListItem {
    #[serde(deserialize_with = "de_opt_u32")]
    id: Option<u32>,
    #[serde(deserialize_with = "de_str")]
    server: String,
    #[serde(deserialize_with = "de_i64")]
    sort: i64,
}

#[derive(Debug, Serialize)]
struct ModMuNodeStatusPayload {
    load: String,
    uptime: u64,
}

/// SSPanel-UIM `/mod_mu/*` WebAPI client supporting **4/9** protocols (`vmess`, `trojan`, single-port `ss`, single-port `ssr`).
#[derive(Clone, Debug)]
pub struct SspanelWebapiPanel {
    client: Client,
    base_url: Url,
    webapi_key: String,
    mu_regex: String,
    mu_suffix: String,
    etags: NodeEtagCaches,
}

impl SspanelWebapiPanel {
    pub fn new(conf: &Conf) -> Result<Self> {
        let (client, base_url, webapi_key) = validate_webapi_base(conf)?;
        Ok(Self {
            client,
            base_url,
            webapi_key,
            mu_regex: conf.ss_ssr.mu_regex.clone(),
            mu_suffix: conf.ss_ssr.mu_suffix.clone(),
            etags: NodeEtagCaches::new(),
        })
    }

    pub const fn supports_protocol(server_type: ServerType) -> bool {
        matches!(
            server_type,
            ServerType::Vmess | ServerType::Trojan | ServerType::Ss | ServerType::Ssr
        )
    }

    fn build_url(&self, sub_path: &str, node_id: Option<u32>) -> Result<Url> {
        let mut url = self.base_url.join(&format!("mod_mu/{sub_path}"))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("key", &self.webapi_key);
            if let Some(nid) = node_id {
                qp.append_pair("node_id", &nid.to_string());
            }
        }
        Ok(url)
    }

    async fn get_cached(&self, node_id: u32, server_type: ServerType, url: Url) -> Result<Arc<[u8]>> {
        let cache = self.etags.for_node(node_id, server_type);
        let (body, _) = fetch_with_etag(&self.client, url.as_str(), None, &cache).await?;
        Ok(body)
    }

    pub async fn pull(&self, node_id: u32, server_type: ServerType) -> Result<PanelData> {
        check_sspanel_protocol(server_type)?;

        // ALL mod_mu requests carry `?key=KEY&node_id=ID`.
        let info_endpoint = format!("nodes/{node_id}/info");
        let info_url = self.build_url(&info_endpoint, Some(node_id))?;
        let users_url = self.build_url("users", Some(node_id))?;
        let rules_url = self.build_url("func/detect_rules", Some(node_id))?;
        let nodes_url_opt = if server_type == ServerType::Ssr {
            Some(self.build_url("nodes", Some(node_id))?)
        } else {
            None
        };

        let (primary_res, mu_nodes) = tokio::join!(
            async {
                tokio::try_join!(
                    async {
                        self.get_cached(node_id, server_type, info_url)
                            .await
                            .map_err(|e| anyhow!("{info_endpoint}: {e}"))
                    },
                    async {
                        self.get_cached(node_id, server_type, users_url)
                            .await
                            .map_err(|e| anyhow!("users: {e}"))
                    },
                    async {
                        self.get_cached(node_id, server_type, rules_url)
                            .await
                            .map_err(|e| anyhow!("func/detect_rules: {e}"))
                    },
                )
            },
            async {
                let Some(nodes_url) = nodes_url_opt else {
                    return Vec::new();
                };
                match self.get_cached(node_id, server_type, nodes_url).await {
                    Ok(bytes) => match unwrap_mod_mu::<Vec<ModMuNodeListItem>>(&bytes) {
                        Ok(list) => list,
                        Err(err) => {
                            tracing::debug!("ssr-{node_id} pull nodes failed: {err}");
                            Vec::new()
                        }
                    },
                    Err(err) => {
                        tracing::debug!("ssr-{node_id} pull nodes failed: {err}");
                        Vec::new()
                    }
                }
            }
        );
        let (info_bytes, users_bytes, rules_bytes) = primary_res?;

        let info: ModMuNodeInfo =
            unwrap_mod_mu(&info_bytes).map_err(|e| anyhow!("{info_endpoint}: {e}"))?;
        let raw_users: Vec<RawSspanelUser> =
            unwrap_mod_mu(&users_bytes).map_err(|e| anyhow!("users: {e}"))?;
        let raw_rules: Vec<ModMuDetectRule> =
            unwrap_mod_mu(&rules_bytes).map_err(|e| anyhow!("func/detect_rules: {e}"))?;

        let _ = info.sort;
        let effective_server = mu_nodes
            .iter()
            .find(|n| n.id == Some(node_id) && !n.server.trim().is_empty())
            .map(|n| n.server.as_str())
            .unwrap_or(&info.server);

        let mut node = parse_sspanel_node(
            server_type,
            effective_server,
            info.custom_config.as_ref(),
            info.node_speedlimit,
            info.traffic_rate,
            &raw_users,
        )?;

        if server_type == ServerType::Ssr && !mu_nodes.is_empty() {
            let fallback_node_host = mu_nodes
                .iter()
                .find(|n| n.id == Some(node_id) || n.sort == 9)
                .or_else(|| mu_nodes.first())
                .and_then(|n| n.server.split(';').next())
                .map(str::trim)
                .unwrap_or("");
            let suffix = if !self.mu_suffix.trim().is_empty() {
                self.mu_suffix.trim()
            } else {
                fallback_node_host
            };
            let regex_tpl = self.mu_regex.trim();
            if !regex_tpl.is_empty() && !suffix.is_empty() {
                let has_port_override = has_sspanel_inside_port_override(
                    effective_server,
                    info.custom_config.as_ref(),
                );
                if node.host.trim().is_empty()
                    && let Some((carrier, _)) =
                        find_valid_ssr_carrier(&raw_users, has_port_override, false)
                {
                    node.host = expand_mu_obfs_host(
                        regex_tpl,
                        suffix,
                        carrier.id.unwrap_or(node_id),
                        &carrier.passwd,
                    );
                }
                if node.server_names.is_empty() {
                    node.server_names = raw_users
                        .iter()
                        .filter(|u| u.is_multi_user == 0 && !u.passwd.is_empty())
                        .filter_map(|u| {
                            let uid = u.id?;
                            Some(expand_mu_obfs_host(regex_tpl, suffix, uid, &u.passwd))
                        })
                        .collect();
                }
            }
        }

        let users = convert_sspanel_users(server_type, raw_users);
        let audit_rules = raw_rules
            .into_iter()
            .filter_map(|r| {
                let id = r.id?;
                let _ = r.rule_type;
                let rule = normalize_detect_list_rule(&r.regex)?;
                Some(PanelAuditRule { id, rule })
            })
            .collect();

        Ok(PanelData {
            node,
            users,
            audit_rules,
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        })
    }

    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        check_sspanel_protocol(server_type)?;

        if !batch.traffic.is_empty() {
            let url = self.build_url("users/traffic", Some(node_id))?;
            let payload = ModMuDataWrapper {
                data: batch
                    .traffic
                    .iter()
                    .map(|r| ModMuTrafficItem {
                        user_id: r.user_id,
                        u: r.up,
                        d: r.down,
                    })
                    .collect(),
            };
            let resp = post_json(&self.client, url.as_str(), None, &payload).await?;
            check_mod_mu_post(&resp)?;
        }

        if !batch.alive_ips.is_empty() {
            let mut items = Vec::new();
            for rec in &batch.alive_ips {
                for ip in &rec.ips {
                    items.push(ModMuAliveIpItem {
                        ip: ip.as_str(),
                        user_id: rec.user_id,
                    });
                }
            }
            if !items.is_empty() {
                let url = self.build_url("users/aliveip", Some(node_id))?;
                let payload = ModMuDataWrapper { data: items };
                let resp = post_json(&self.client, url.as_str(), None, &payload).await?;
                check_mod_mu_post(&resp)?;
            }
        }

        if !batch.audit_logs.is_empty() {
            let url = self.build_url("users/detectlog", Some(node_id))?;
            let payload = ModMuDataWrapper {
                data: batch
                    .audit_logs
                    .iter()
                    .map(|r| ModMuDetectLogItem {
                        list_id: r.audit_id,
                        user_id: r.user_id,
                    })
                    .collect(),
            };
            let resp = post_json(&self.client, url.as_str(), None, &payload).await?;
            check_mod_mu_post(&resp)?;
        }

        Ok(())
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        status: &NodeStatusReport,
    ) -> Result<()> {
        check_sspanel_protocol(server_type)?;
        let endpoint = format!("nodes/{node_id}/info");
        // POST /mod_mu/nodes/{id}/info also carries `?key=KEY&node_id=ID`.
        let url = self.build_url(&endpoint, Some(node_id))?;
        let payload = ModMuNodeStatusPayload {
            load: format!("{:.2} {:.2} {:.2}", status.load1, status.load5, status.load15),
            uptime: status.uptime,
        };
        let res = async {
            let resp = post_json(&self.client, url.as_str(), None, &payload)
                .await
                .map_err(|e| anyhow!("{endpoint}: {e}"))?;
            check_mod_mu_post(&resp).map_err(|e| anyhow!("{endpoint}: {e}"))
        }
        .await;
        if let Err(err) = res {
            tracing::debug!("{server_type}-{node_id} push status failed: {err}");
        }
        Ok(())
    }
}
