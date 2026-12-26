use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::conf::raw::RawConf;

/// Supported inbound proxy server protocols.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerType {
    Vmess = 0,
    Vless = 1,
    Trojan = 2,
    Ss = 3,
    Ssr = 4,
    Hysteria = 5,
    Anytls = 6,
    Mieru = 7,
    Socks = 8,
}

impl ServerType {
    /// Strict configuration parser matching `soga.confnodes=` and `server_type=`.
    ///
    /// Note: `"hysteria"` is accepted (running the Hysteria2 QUIC stack), whereas `"hysteria2"` is
    /// rejected in `soga.conf` with `"unknown server type 'hysteria2'"`.
    pub fn from_config_str(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        match lower.as_str() {
            "v2ray" | "vmess" => Ok(Self::Vmess),
            "vless" => Ok(Self::Vless),
            "trojan" => Ok(Self::Trojan),
            "ss" | "shadowsocks" => Ok(Self::Ss),
            "ssr" | "shadowsocksr" => Ok(Self::Ssr),
            "hysteria" => Ok(Self::Hysteria),
            "anytls" => Ok(Self::Anytls),
            "mieru" => Ok(Self::Mieru),
            "socks" => Ok(Self::Socks),
            _ => bail!("unknown server type '{}'", lower),
        }
    }

    /// Loose protocol parser for panel API responses (also accepts `"hysteria2"` in addition to all
    /// [`ServerType::from_config_str`] names).
    pub fn from_loose_str(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        if lower == "hysteria2" {
            return Ok(Self::Hysteria);
        }
        Self::from_config_str(&lower)
    }

    /// Canonical lowercase protocol identifier.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Vmess => "vmess",
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Ss => "ss",
            Self::Ssr => "ssr",
            Self::Hysteria => "hysteria",
            Self::Anytls => "anytls",
            Self::Mieru => "mieru",
            Self::Socks => "socks",
        }
    }
}

impl fmt::Display for ServerType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ServerType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_config_str(s)
    }
}

/// A single configured `(node_id, server_type)` runner tuple (`8` bytes in `soga v3.1.0`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeSpec {
    pub node_id: u32,
    pub server_type: ServerType,
}

impl NodeSpec {
    pub const fn new(node_id: u32, server_type: ServerType) -> Self {
        Self {
            node_id,
            server_type,
        }
    }
}

impl fmt::Display for NodeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.server_type, self.node_id)
    }
}

/// Parse `nodes=type:1,2;type2:3` or fall back to `server_type` + `node_id` ( lines 6167..6830).
///
/// Returns `(deduplicated_nodes, used_nodes_override)`:
/// - When `nodes_str.trim()` is non-empty, `fallback_server_type` and `fallback_node_ids` are ignored
///   (logging `"nodes is set, server_type and node_id are ignored"` if either fallback argument is non-empty),
///   and `used_nodes_override` is `true`.
/// - When `nodes_str.trim()` is empty, parses `fallback_server_type` and comma-separated `fallback_node_ids`
///   (silently skipping `0`, negative, or invalid integer segments), and `used_nodes_override` is `false`.
/// - Preserves insertion order while deduplicating identical `(node_id, server_type)` tuples.
/// - Fails with `"no node configured, please set node_id or nodes"` if the final list is empty.
pub fn parse_nodes_spec(
    nodes_str: &str,
    fallback_server_type: &str,
    fallback_node_ids: &str,
) -> Result<(Vec<NodeSpec>, bool)> {
    let nodes_trimmed = nodes_str.trim();
    let mut specs = Vec::new();
    let mut seen = HashSet::new();

    if !nodes_trimmed.is_empty() {
        if !fallback_server_type.trim().is_empty() || !fallback_node_ids.trim().is_empty() {
            warn!("nodes is set, server_type and node_id are ignored");
        }

        for raw_item in nodes_trimmed.split(';') {
            let item = raw_item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((type_part, ids_part)) = item.split_once(':') else {
                bail!("invalid nodes item '{}', expected type:id,id", item);
            };
            let server_type = ServerType::from_config_str(type_part)?;
            let mut item_count = 0usize;

            for raw_id in ids_part.split(',') {
                let id_str = raw_id.trim();
                if id_str.is_empty() {
                    continue;
                }
                let Ok(node_id) = id_str.parse::<u32>() else {
                    bail!("invalid node id '{}' in nodes item '{}'", id_str, item);
                };
                item_count += 1;
                let spec = NodeSpec {
                    node_id,
                    server_type,
                };
                if seen.insert(spec) {
                    specs.push(spec);
                }
            }

            if item_count == 0 {
                bail!("invalid nodes item '{}', expected type:id,id", item);
            }
        }

        if specs.is_empty() {
            bail!("no node configured, please set node_id or nodes");
        }
        return Ok((specs, true));
    }

    let server_type = ServerType::from_config_str(fallback_server_type)?;
    for raw_id in fallback_node_ids.split(',') {
        let id_str = raw_id.trim();
        if id_str.is_empty() {
            continue;
        }
        if let Ok(node_id) = id_str.parse::<u32>() {
            let spec = NodeSpec {
                node_id,
                server_type,
            };
            if seen.insert(spec) {
                specs.push(spec);
            }
        }
    }

    if specs.is_empty() {
        bail!("no node configured, please set node_id or nodes");
    }
    Ok((specs, false))
}

/// Extract and parse [`NodeSpec`]s from [`RawConf`], checking explicit user overrides before logging
/// `"nodes is set, server_type and node_id are ignored"`.
pub(crate) fn parse_nodes_from_raw(raw: &RawConf) -> Result<Vec<NodeSpec>> {
    if let Some(explicit_nodes) = raw.get_explicit_non_empty("nodes") {
        let explicit_server_type = raw.get_explicit_non_empty("server_type").unwrap_or("");
        let explicit_node_id = raw.get_explicit_non_empty("node_id").unwrap_or("");
        let (specs, _) =
            parse_nodes_spec(explicit_nodes, explicit_server_type, explicit_node_id)?;
        Ok(specs)
    } else {
        let (specs, _) = parse_nodes_spec("", raw.get("server_type"), raw.get("node_id"))?;
        Ok(specs)
    }
}
