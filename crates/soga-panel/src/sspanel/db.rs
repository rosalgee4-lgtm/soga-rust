use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use anyhow::{Result, bail};
use soga_config::{Conf, ServerType};

use crate::db::{Db, escape_sql_str, row_f64, row_i64, row_opt_f64, row_string, row_u32, row_u64};
use crate::serde_util::normalize_detect_list_rule;
use crate::sspanel::node::{check_sspanel_protocol, parse_sspanel_node};
use crate::sspanel::user::{RawSspanelUser, convert_sspanel_users};
use crate::{
    AliveIpRecord, AuditLogRecord, NodeStatusReport, PanelAuditRule, PanelData, SubmitBatch,
    TrafficRecord,
};

// ============================================================================
// Exact 12 MySQL SQL Statement Builders for `sspanel-uim` (`api=db`, §6.3)
// ============================================================================

/// Pull SQL #1: Fetch node configuration, group, class, and bandwidth cap.
pub fn sql_select_node(node_id: u32) -> String {
    format!(
        "select server, node_speedlimit, node_bandwidth_limit, node_bandwidth, node_group, node_class from ss_node where id = {node_id}"
    )
}

/// Pull SQL #2: Update node heartbeat Unix timestamp.
pub fn sql_update_heartbeat(node_id: u32, unix_sec: u64) -> String {
    format!("update ss_node set node_heartbeat = {unix_sec} where id = {node_id}")
}

/// Pull SQL #3: Dynamic `information_schema` probe for `user.uuid` column.
pub const fn sql_probe_user_uuid_column() -> &'static str {
    "select 1 from information_schema.columns where table_schema = database() and table_name = 'user' and column_name = 'uuid'"
}

/// Pull SQL #4: Fetch eligible enabled users matching class, group, expiry, and quota.
pub fn sql_select_users(
    has_uuid_col: bool,
    node_group: i64,
    node_class: i64,
    now_datetime: &str,
) -> String {
    let uuid_expr = if has_uuid_col { "uuid" } else { "''" };
    let group_class_filter = if node_group != 0 {
        format!("(class >= {node_class} and node_group = {node_group})")
    } else {
        format!("class >= {node_class}")
    };
    let escaped_now = escape_sql_str(now_datetime);
    format!(
        "select id, passwd, {uuid_expr}, node_speedlimit, node_connector, port, method, protocol, obfs, is_multi_user, u + d, transfer_enable from user where enable = 1 and expire_in > '{escaped_now}' and u + d < transfer_enable and ({group_class_filter} or is_admin = 1)"
    )
}

/// Pull SQL #5: Fetch global audit detection regex list.
pub const fn sql_select_detect_list() -> &'static str {
    "select id, regex from detect_list"
}

/// Submit SQL #6: Fetch live node `traffic_rate` multiplier.
pub fn sql_select_traffic_rate(node_id: u32) -> String {
    format!("select traffic_rate from ss_node where id = {node_id}")
}

/// Submit SQL #7: Single-statement `CASE id` batch user traffic accumulation.
pub fn sql_batch_update_user_traffic(
    traffic: &[TrafficRecord],
    rate: f64,
    unix_sec: u64,
) -> Option<String> {
    if traffic.is_empty() {
        return None;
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

    Some(format!(
        "update user set u = case id{u_cases} end, d = case id{d_cases} end, t = {unix_sec} where id in ({ids})"
    ))
}

/// Submit SQL #8: Accumulate node raw unscaled bandwidth.
pub fn sql_update_node_bandwidth(node_id: u32, total_raw_bytes: u64) -> String {
    format!("update ss_node set node_bandwidth = node_bandwidth + {total_raw_bytes} where id = {node_id}")
}

/// Submit SQL #9a: Dynamic `information_schema` probe for `user_traffic_log` table.
pub const fn sql_probe_traffic_log_table() -> &'static str {
    "select 1 from information_schema.tables where table_schema = database() and table_name = 'user_traffic_log'"
}

/// Format scaled traffic bytes into 2-decimal human-readable units (`B`/`KB`/`MB`/`GB`/`TB`).
pub fn format_human_traffic(scaled_bytes: f64) -> String {
    let val = if scaled_bytes.is_finite() && scaled_bytes > 0.0 {
        scaled_bytes
    } else {
        0.0
    };
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    if val >= TB {
        format!("{:.2}TB", val / TB)
    } else if val >= GB {
        format!("{:.2}GB", val / GB)
    } else if val >= MB {
        format!("{:.2}MB", val / MB)
    } else if val >= KB {
        format!("{:.2}KB", val / KB)
    } else {
        format!("{:.2}B", val)
    }
}

/// Submit SQL #9b ( +): Multi-row insert into `user_traffic_log`.
pub fn sql_insert_user_traffic_log(
    node_id: u32,
    traffic: &[TrafficRecord],
    rate: f64,
    unix_sec: u64,
) -> Option<String> {
    if traffic.is_empty() {
        return None;
    }
    let eff_rate = if rate.is_finite() && rate >= 0.0 {
        rate
    } else {
        1.0
    };

    let mut sql = String::from(
        "insert into user_traffic_log(user_id, u, d, node_id, rate, traffic, log_time) values ",
    );
    for (idx, rec) in traffic.iter().enumerate() {
        if idx > 0 {
            sql.push(',');
        }
        let raw_sum = rec.up.saturating_add(rec.down) as f64;
        let human = format_human_traffic(raw_sum * eff_rate);
        let _ = write!(
            sql,
            "({},{},{},{},{},'{}',{})",
            rec.user_id, rec.up, rec.down, node_id, eff_rate, human, unix_sec
        );
    }
    Some(sql)
}

/// Submit SQL #10a ( +): Multi-row insert into `alive_ip`.
pub fn sql_insert_alive_ip(
    node_id: u32,
    alive_ips: &[AliveIpRecord],
    unix_sec: u64,
) -> Option<String> {
    let mut values = Vec::new();
    for rec in alive_ips {
        for ip in &rec.ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                values.push(format!(
                    "({},{},'{}',{})",
                    node_id,
                    rec.user_id,
                    escape_sql_str(trimmed),
                    unix_sec
                ));
            }
        }
    }
    if values.is_empty() {
        return None;
    }
    Some(format!(
        "insert into alive_ip(nodeid, userid, ip, datetime) values {}",
        values.join(",")
    ))
}

/// Submit SQL #10b: Insert node online user count into `ss_node_online_log`.
pub fn sql_insert_node_online_log(node_id: u32, online_user_count: usize, unix_sec: u64) -> String {
    format!(
        "insert into ss_node_online_log(node_id, online_user, log_time) values ({node_id}, {online_user_count}, {unix_sec})"
    )
}

/// Submit SQL #11a: Primary 4-column `detect_log` batch insert.
pub fn sql_insert_detect_log_4col(
    node_id: u32,
    logs: &[AuditLogRecord],
    unix_sec: u64,
) -> Option<String> {
    if logs.is_empty() {
        return None;
    }
    let mut sql = String::from("insert into detect_log(user_id, list_id, datetime, node_id) values ");
    for (idx, log) in logs.iter().enumerate() {
        if idx > 0 {
            sql.push(',');
        }
        let _ = write!(
            sql,
            "({},{},{},{})",
            log.user_id, log.audit_id, unix_sec, node_id
        );
    }
    Some(sql)
}

/// Submit SQL #11b: Fallback 5-column `detect_log` batch insert (`status = 0`).
pub fn sql_insert_detect_log_5col(
    node_id: u32,
    logs: &[AuditLogRecord],
    unix_sec: u64,
) -> Option<String> {
    if logs.is_empty() {
        return None;
    }
    let mut sql =
        String::from("insert into detect_log(user_id, list_id, datetime, node_id, status) values ");
    for (idx, log) in logs.iter().enumerate() {
        if idx > 0 {
            sql.push(',');
        }
        let _ = write!(
            sql,
            "({},{},{},{},0)",
            log.user_id, log.audit_id, unix_sec, node_id
        );
    }
    Some(sql)
}

/// Status SQL #12: Insert system load and uptime into `ss_node_info`.
pub fn sql_insert_node_info(
    node_id: u32,
    uptime_sec: u64,
    load1: f64,
    load5: f64,
    load15: f64,
    unix_sec: u64,
) -> String {
    format!(
        "insert into ss_node_info(node_id, uptime, `load`, log_time) values ({node_id}, {uptime_sec}, '{load1:.2} {load5:.2} {load15:.2}', {unix_sec})"
    )
}

fn current_unix_sec() -> u64 {
    soga_common::ntp::now_secs()
}

fn current_mysql_datetime_local() -> String {
    let (y, m, d, hh, mm, ss) = soga_common::logger::local_ymdhms(current_unix_sec() as i64);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
}

/// SSPanel-UIM direct MySQL client (`api=db`) supporting **4/9** protocols and all 12 SQL statements.
#[derive(Clone, Debug)]
pub struct SspanelDbPanel {
    db: Db,
    has_uuid_col: Arc<OnceLock<bool>>,
    has_traffic_log_table: Arc<OnceLock<bool>>,
}

impl SspanelDbPanel {
    pub fn new(conf: &Conf) -> Result<Self> {
        let db = Db::new(&conf.panel)?;
        Ok(Self {
            db,
            has_uuid_col: Arc::new(OnceLock::new()),
            has_traffic_log_table: Arc::new(OnceLock::new()),
        })
    }

    pub const fn supports_protocol(server_type: ServerType) -> bool {
        matches!(
            server_type,
            ServerType::Vmess | ServerType::Trojan | ServerType::Ss | ServerType::Ssr
        )
    }

    async fn detect_user_uuid_column(&self) -> Result<bool> {
        if let Some(&cached) = self.has_uuid_col.get() {
            return Ok(cached);
        }
        let rows = self.db.query_rows(sql_probe_user_uuid_column()).await?;
        let exists = !rows.is_empty();
        let _ = self.has_uuid_col.set(exists);
        Ok(exists)
    }

    async fn detect_traffic_log_table(&self) -> Result<bool> {
        if let Some(&cached) = self.has_traffic_log_table.get() {
            return Ok(cached);
        }
        let rows = self.db.query_rows(sql_probe_traffic_log_table()).await?;
        let exists = !rows.is_empty();
        let _ = self.has_traffic_log_table.set(exists);
        Ok(exists)
    }

    pub async fn pull(&self, node_id: u32, server_type: ServerType) -> Result<PanelData> {
        check_sspanel_protocol(server_type)?;

        // 1. Query ss_node
        let node_rows = self.db.query_rows(&sql_select_node(node_id)).await?;
        let Some(nrow) = node_rows.first() else {
            bail!("node {} not found", node_id);
        };

        let server_str = row_string(nrow, 0)?;
        let node_speedlimit = row_f64(nrow, 1)?;
        let node_bandwidth_limit = row_u64(nrow, 2)?;
        let node_bandwidth = row_u64(nrow, 3)?;
        let node_group = row_i64(nrow, 4)?;
        let node_class = row_i64(nrow, 5)?;

        // 2. Update node heartbeat (non-fatal on read-only replicas, L8746)
        let now_sec = current_unix_sec();
        if let Err(err) = self
            .db
            .exec_drop(&sql_update_heartbeat(node_id, now_sec))
            .await
        {
            tracing::warn!("{server_type}-{node_id} heartbeat failed: {err}");
        }

        // 3. Probe user.uuid column
        let has_uuid = self.detect_user_uuid_column().await?;

        // 4. Query eligible users using host local timezone (`libc::localtime_r`)
        let now_dt = current_mysql_datetime_local();
        let user_rows = self
            .db
            .query_rows(&sql_select_users(has_uuid, node_group, node_class, &now_dt))
            .await?;

        let mut raw_users = Vec::with_capacity(user_rows.len());
        for r in &user_rows {
            let id = row_u32(r, 0)?;
            let passwd = row_string(r, 1)?;
            let uuid = row_string(r, 2)?;
            let speedlimit = row_f64(r, 3)?;
            let connector = row_f64(r, 4)?;
            let port = (row_u64(r, 5)?.min(65535)) as u16;
            let method = row_string(r, 6)?;
            let protocol = row_string(r, 7)?;
            let obfs = row_string(r, 8)?;
            let is_multi_user = row_i64(r, 9)?;

            raw_users.push(RawSspanelUser {
                id: Some(id),
                passwd,
                uuid,
                port,
                method,
                protocol,
                obfs,
                is_multi_user,
                node_speedlimit: speedlimit,
                node_connector: connector,
            });
        }

        // Parse node topology (using carrier users if single-port SS/SSR needs them)
        let node = parse_sspanel_node(
            server_type,
            &server_str,
            None,
            node_speedlimit,
            1.0,
            &raw_users,
        )?;

        // Node bandwidth circuit breaker (§6.3.A.1): refuse normal user forwarding when exhausted
        let users = if node_bandwidth_limit > 0 && node_bandwidth >= node_bandwidth_limit {
            Vec::new()
        } else {
            convert_sspanel_users(server_type, raw_users)
        };

        // 5. Query detect_list ( L14434 -> ->)
        let detect_rows = self.db.query_rows(sql_select_detect_list()).await?;
        let mut audit_rules = Vec::with_capacity(detect_rows.len());
        for r in &detect_rows {
            let id = row_u32(r, 0)?;
            let regex = row_string(r, 1)?;
            if id > 0
                && let Some(rule) = normalize_detect_list_rule(&regex)
            {
                audit_rules.push(PanelAuditRule { id, rule });
            }
        }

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

        if batch.traffic.is_empty() && batch.alive_ips.is_empty() && batch.audit_logs.is_empty() {
            return Ok(());
        }

        let now_sec = current_unix_sec();
        let mut tx_statements: Vec<String> = Vec::new();

        if !batch.traffic.is_empty() {
            // 6. Query node live `traffic_rate`
            let rate_rows = self
                .db
                .query_rows(&sql_select_traffic_rate(node_id))
                .await?;
            let raw_rate = match rate_rows.first() {
                Some(r) => row_opt_f64(r, 0).ok().flatten().unwrap_or(1.0),
                None => 1.0,
            };
            let rate = if raw_rate.is_finite() && raw_rate >= 0.0 {
                raw_rate
            } else {
                1.0
            };

            // 7. Batch CASE id user traffic update
            if let Some(update_users_sql) =
                sql_batch_update_user_traffic(&batch.traffic, rate, now_sec)
            {
                tx_statements.push(update_users_sql);
            }

            // 8. Node raw bandwidth update
            let total_raw: u64 = batch
                .traffic
                .iter()
                .fold(0u64, |acc, r| acc.saturating_add(r.up.saturating_add(r.down)));
            if total_raw > 0 {
                tx_statements.push(sql_update_node_bandwidth(node_id, total_raw));
            }

            // 9. Optional `user_traffic_log` insert
            if self.detect_traffic_log_table().await?
                && let Some(tlog_sql) =
                    sql_insert_user_traffic_log(node_id, &batch.traffic, rate, now_sec)
            {
                tx_statements.push(tlog_sql);
            }
        }

        // 10. `alive_ip` & `ss_node_online_log`
        if !batch.alive_ips.is_empty() {
            let active_user_count = batch
                .alive_ips
                .iter()
                .filter(|r| r.ips.iter().any(|ip| !ip.trim().is_empty()))
                .count();
            if let Some(alive_sql) = sql_insert_alive_ip(node_id, &batch.alive_ips, now_sec) {
                tx_statements.push(alive_sql);
                tx_statements.push(sql_insert_node_online_log(
                    node_id,
                    active_user_count,
                    now_sec,
                ));
            }
        }

        // 11. `detect_log` 4-col -> 5-col fallback inside the same transaction
        let detect_pair = if !batch.audit_logs.is_empty() {
            match (
                sql_insert_detect_log_4col(node_id, &batch.audit_logs, now_sec),
                sql_insert_detect_log_5col(node_id, &batch.audit_logs, now_sec),
            ) {
                (Some(p), Some(f)) => Some((p, f)),
                _ => None,
            }
        } else {
            None
        };

        let fb_refs = detect_pair
            .as_ref()
            .map(|(p, f)| (p.as_str(), f.as_str()));
        self.db
            .exec_tx_with_fallback(&tx_statements, fb_refs)
            .await
    }

    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        status: &NodeStatusReport,
    ) -> Result<()> {
        check_sspanel_protocol(server_type)?;
        let now_sec = current_unix_sec();
        let sql = sql_insert_node_info(
            node_id,
            status.uptime,
            status.load1,
            status.load5,
            status.load15,
            now_sec,
        );
        self.db.exec_drop(&sql).await
    }
}
