use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soga_config::ServerType;

use crate::serde_util::{de_str, de_string_vec};
use crate::v2raysocks::user::{
    XrayInbound, apply_xray_inbound_to_node, convert_v2raysocks_users, extract_users_array,
};
use crate::{PanelAuditRule, PanelData};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WhmcsRoutingRule {
    #[serde(rename = "outboundTag", alias = "outbound_tag", deserialize_with = "de_str")]
    pub outbound_tag: String,
    #[serde(alias = "protocols", deserialize_with = "de_string_vec")]
    pub protocol: Vec<String>,
    #[serde(alias = "domains", deserialize_with = "de_string_vec")]
    pub domain: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WhmcsRouting {
    pub rules: Vec<WhmcsRoutingRule>,
}

#[derive(Debug, Serialize)]
pub struct WhmcsTrafficItem {
    pub uid: u32,
    pub u: u64,
    pub d: u64,
}

#[derive(Debug, Serialize)]
pub struct WhmcsOnlineItem<'a> {
    pub uid: u32,
    pub ip: &'a str,
}

#[derive(Debug, Serialize)]
pub struct WhmcsIllegalItem {
    pub uid: u32,
}

#[derive(Debug, Serialize)]
pub struct WhmcsStatusPayload {
    pub cpu: String,
    pub mem: String,
    pub net: String,
    pub disk: String,
    pub uptime: u64,
}

pub fn parse_webapi_pull(
    server_type: ServerType,
    config_bytes: &[u8],
    users_bytes: &[u8],
) -> Result<PanelData> {
    if !matches!(
        server_type,
        ServerType::Vmess | ServerType::Trojan | ServerType::Ss
    ) {
        bail!("whmcs webapi does not support {}", server_type);
    }

    let root_val: Value = serde_json::from_slice(config_bytes)?;
    let (inbounds, routing_rules): (Vec<XrayInbound>, Vec<WhmcsRoutingRule>) = match root_val {
        // Tuple layout `[inbounds, routing_rules]` ( L286-330)
        Value::Array(arr) => {
            if arr.is_empty() {
                bail!("inbounds is empty");
            }
            if arr.first().is_some_and(Value::is_array) {
                let ibs: Vec<XrayInbound> = serde_json::from_value(arr[0].clone())?;
                let rrules: Vec<WhmcsRoutingRule> = if let Some(second) = arr.get(1) {
                    if second.is_array() {
                        serde_json::from_value(second.clone())?
                    } else if second.is_object() {
                        let r: WhmcsRouting = serde_json::from_value(second.clone())?;
                        r.rules
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                (ibs, rrules)
            } else {
                let ibs: Vec<XrayInbound> = serde_json::from_value(Value::Array(arr))?;
                (ibs, Vec::new())
            }
        }
        Value::Object(mut map) => {
            let eff_map = if !map.contains_key("inbounds")
                && !map.contains_key("port")
                && let Some(Value::Object(inner)) = map.remove("data")
            {
                inner
            } else {
                map
            };

            if let Some(msg) = eff_map.get("msg").and_then(Value::as_str)
                && !eff_map.contains_key("inbounds")
                && !eff_map.contains_key("port")
                && !msg.trim().is_empty()
            {
                bail!("{}", msg.trim());
            }

            let routing_rules = if let Some(rval) = eff_map.get("routing") {
                if rval.is_array() {
                    serde_json::from_value(rval.clone())?
                } else if rval.is_object() {
                    let r: WhmcsRouting = serde_json::from_value(rval.clone())?;
                    r.rules
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            if let Some(ib_val) = eff_map.get("inbounds") {
                let ibs: Vec<XrayInbound> = serde_json::from_value(ib_val.clone())?;
                (ibs, routing_rules)
            } else if eff_map.contains_key("port") {
                let single: XrayInbound = serde_json::from_value(Value::Object(eff_map))?;
                (vec![single], routing_rules)
            } else {
                bail!("inbounds is empty");
            }
        }
        _ => bail!("inbounds is empty"),
    };

    if inbounds.is_empty() {
        bail!("inbounds is empty");
    }

    let selected_inbound = if let Some(pos) = inbounds.iter().position(|ib| ib.tag == "proxy") {
        inbounds.into_iter().nth(pos).unwrap()
    } else {
        inbounds.into_iter().next().unwrap()
    };

    let mut node = apply_xray_inbound_to_node(server_type, selected_inbound)?;
    let mut audit_rules = Vec::new();

    // Extract `routing.rules` where `outboundTag == "block"` ( L58100-58230)
    for rule in routing_rules {
        if !rule.outbound_tag.trim().eq_ignore_ascii_case("block") {
            continue;
        }
        for proto in &rule.protocol {
            if proto.trim().eq_ignore_ascii_case("bittorrent") {
                node.forbidden_bit_torrent = true;
            }
        }
        for dom in &rule.domain {
            let d = dom.trim();
            if d.is_empty() {
                continue;
            }
            node.block_rules.push(d.to_owned());
            audit_rules.push(PanelAuditRule {
                id: 0,
                rule: d.to_owned(),
            });
        }
    }

    let raw_users = extract_users_array(users_bytes)?;
    let users = convert_v2raysocks_users(server_type, &mut node.flow, raw_users);

    Ok(PanelData {
        node,
        users,
        audit_rules,
        white_list: Vec::new(),
        pull_interval_secs: None,
        push_interval_secs: None,
    })
}
