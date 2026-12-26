use std::fmt::Write as _;

use anyhow::{Result, bail};
use soga_config::{Conf, ServerType, WhmcsConf};
use soga_proxy::{PanelCredential, ProxyUser, TlsMode, TransportKind};
use tracing::warn;

use crate::db::{Db, row_f64, row_string, row_u32};
use crate::{NodeStatusReport, PanelData, PanelNodeConfig, SubmitBatch, TrafficRecord, mbps_to_bps};

/// Select the WHMCS `user` table 4 dynamic projection columns `(pk, cred, speed_col, extra_col)`
/// matching /.
pub fn whmcs_select_columns(
    server_type: ServerType,
) -> Result<(&'static str, &'static str, &'static str, &'static str)> {
    match server_type {
        ServerType::Vmess | ServerType::Trojan => Ok(("id", "uuid", "null", "null")),
        ServerType::Ss => Ok(("id", "uuid", "speedlimitss", "null")),
        ServerType::Ssr => Ok(("pid", "passwd", "null", "port")),
        other => bail!("whmcs does not support {}", other),
    }
}

/// Select the WHMCS `user` table primary key column (`pid` for `Ssr`, `id` for `Vmess | Trojan | Ss`).
pub fn whmcs_primary_key_column(server_type: ServerType) -> Result<&'static str> {
    let (pk, _, _, _) = whmcs_select_columns(server_type)?;
    Ok(pk)
}

/// WHMCS DB Pull SQL ( &).
pub fn sql_select_whmcs_users(server_type: ServerType) -> Result<String> {
    let (c0, c1, c2, c3) = whmcs_select_columns(server_type)?;
    Ok(format!(
        "select {c0}, {c1}, {c2}, {c3}, u, d, transfer_enable from user where enable = 1 and u + d < transfer_enable"
    ))
}

/// WHMCS DB Batch `CASE {pk}` traffic update SQL.
pub fn sql_batch_update_whmcs_traffic(
    server_type: ServerType,
    traffic: &[TrafficRecord],
    rate: f64,
    unix_sec: u64,
) -> Result<Option<String>> {
    let pk = whmcs_primary_key_column(server_type)?;
    if traffic.is_empty() {
        return Ok(None);
    }
    let eff_rate = if rate.is_finite() && rate >= 0.0 {
        rate
    } else {
        1.0
    };

    let mut u_cases = String::new();
    let mut d_cases = String::new();
    let mut ids = String::new();

    for (idx, rec) in traffic.iter().enumerate() {
        let u_scaled = ((rec.up as f64) * eff_rate).round().max(0.0) as u64;
        let d_scaled = ((rec.down as f64) * eff_rate).round().max(0.0) as u64;
        let _ = write!(u_cases, " when {} then u + {}", rec.user_id, u_scaled);
        let _ = write!(d_cases, " when {} then d + {}", rec.user_id, d_scaled);
        if idx > 0 {
            ids.push(',');
        }
        let _ = write!(ids, "{}", rec.user_id);
    }

    Ok(Some(format!(
        "update user set u = case {pk}{u_cases} end, d = case {pk}{d_cases} end, t = {unix_sec} where {pk} in ({ids})"
    )))
}

/// Validate local `whmcs_*` settings and assemble a static [`PanelNodeConfig`] (§7.3.(2)).
pub fn build_whmcs_db_node_config(
    whmcs: &WhmcsConf,
    server_type: ServerType,
) -> Result<PanelNodeConfig> {
    let _ = whmcs_select_columns(server_type)?;

    if !(1..=65535).contains(&whmcs.port) {
        bail!("invalid whmcs_port");
    }

    let mut node = PanelNodeConfig::new(server_type, whmcs.port as u16);
    node.traffic_rate = if whmcs.rate.is_finite() && whmcs.rate >= 0.0 {
        whmcs.rate
    } else {
        1.0
    };

    match server_type {
        ServerType::Vmess => {
            if !(0..=65535).contains(&whmcs.alter_id) {
                bail!("invalid whmcs_alter_id");
            }
            node.alter_id = whmcs.alter_id as u16;
            match whmcs.net.trim().to_ascii_lowercase().as_str() {
                "tcp" => node.transport = TransportKind::Tcp,
                "ws" => {
                    node.transport = TransportKind::Ws;
                    node.path = whmcs.ws_path.clone();
                }
                "h2" => {
                    node.transport = TransportKind::H2;
                    node.path = whmcs.ws_path.clone();
                }
                "grpc" => {
                    node.transport = TransportKind::Grpc;
                    node.service_name = whmcs.service_name.clone();
                }
                other => bail!("unsupported whmcs_net '{}'", other),
            }
            node.tls_mode = if whmcs.tls {
                TlsMode::Tls
            } else {
                TlsMode::None
            };
        }
        // WHMCS `api=db` Trojan unconditionally uses `TransportKind::Tcp` and `TlsMode::Tls`.
        ServerType::Trojan => {
            node.transport = TransportKind::Tcp;
            node.tls_mode = TlsMode::Tls;
        }
        ServerType::Ss => {
            if whmcs.method.trim().is_empty() {
                bail!("whmcs_method is empty");
            }
            node.cipher = whmcs.method.trim().to_owned();
            node.method = node.cipher.clone();
            node.password = whmcs.password.clone();
            node.single_port_mode = true;
        }
        ServerType::Ssr => {
            if whmcs.method.trim().is_empty() {
                bail!("whmcs_method is empty");
            }
            if whmcs.password.trim().is_empty() {
                bail!("whmcs_password is empty");
            }
            if whmcs.protocol.trim().is_empty() {
                bail!("whmcs_protocol is empty");
            }
            if whmcs.obfs.trim().is_empty() {
                bail!("whmcs_obfs is empty");
            }
            node.method = whmcs.method.trim().to_owned();
            node.cipher = node.method.clone();
            node.password = whmcs.password.clone();
            node.protocol = whmcs.protocol.trim().to_owned();
            node.obfs = whmcs.obfs.trim().to_owned();
            node.single_port_mode = true;
        }
        other => bail!("whmcs does not support {}", other),
    }

    Ok(node)
}

/// WHMCS direct MySQL client (`api=db`) supporting **4/9** protocols (`vmess`, `trojan`, `ss`, `ssr`).
#[derive(Clone, Debug)]
pub struct WhmcsDbPanel {
    db: Db,
    whmcs: WhmcsConf,
}

impl WhmcsDbPanel {
    pub fn new(conf: &Conf) -> Result<Self> {
        let db = Db::new(&conf.panel)?;
        Ok(Self {
            db,
            whmcs: conf.whmcs.clone(),
        })
    }

    pub const fn supports_protocol(server_type: ServerType) -> bool {
        matches!(
            server_type,
            ServerType::Vmess | ServerType::Trojan | ServerType::Ss | ServerType::Ssr
        )
    }

    pub async fn pull(&self, _node_id: u32, server_type: ServerType) -> Result<PanelData> {
        let sql = sql_select_whmcs_users(server_type)?;
        let node = build_whmcs_db_node_config(&self.whmcs, server_type)?;

        let rows = self.db.query_rows(&sql).await?;
        let mut users = Vec::with_capacity(rows.len());
        let mut skipped = 0usize;

        for r in &rows {
            let id = row_u32(r, 0)?;
            let cred_str = row_string(r, 1)?;
            let speedlimit = if server_type == ServerType::Ss {
                row_f64(r, 2)?
            } else {
                0.0
            };
            if server_type == ServerType::Ssr {
                let _port = row_u32(r, 3)?;
            }

            if cred_str.trim().is_empty() {
                skipped += 1;
                continue;
            }

            let credential = match server_type {
                ServerType::Vmess => PanelCredential::Uuid(cred_str.trim().to_owned()),
                ServerType::Trojan | ServerType::Ss => {
                    PanelCredential::Password(cred_str.trim().to_owned())
                }
                _ => PanelCredential::Password(cred_str),
            };

            users.push(ProxyUser {
                id,
                speed_limit_bps: mbps_to_bps(speedlimit),
                device_limit: 0,
                tcp_limit: 0,
                credential,
            });
        }

        if skipped > 0 {
            warn!("skip {} users without credential", skipped);
        }

        Ok(PanelData {
            node,
            users,
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        })
    }

    pub async fn submit(
        &self,
        _node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        let now_sec = soga_common::ntp::now_secs();

        if let Some(sql) =
            sql_batch_update_whmcs_traffic(server_type, &batch.traffic, self.whmcs.rate, now_sec)?
        {
            self.db.exec_drop(&sql).await?;
        }

        Ok(())
    }

    pub async fn submit_status(
        &self,
        _node_id: u32,
        server_type: ServerType,
        _status: &NodeStatusReport,
    ) -> Result<()> {
        let _ = whmcs_select_columns(server_type)?;
        Ok(())
    }
}
