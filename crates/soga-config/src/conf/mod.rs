pub mod access_log;
pub mod log;
pub mod panel;
pub mod parse;
pub mod raw;
pub mod redis_ip_limit;
pub mod redis_speed_limit;
pub mod redis_tcp_limit;

use std::io::ErrorKind;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tracing::info;

pub use access_log::{AccessLogConf, normalize_clickhouse_url};
pub use log::{LogConf, normalize_log_dir};
pub use panel::node::{NodeSpec, ServerType, parse_nodes_spec};
pub use panel::{ApiMode, ApiType, PanelConf, PanelType, WhmcsConf};
pub use parse::{
    AuditSniffConf, BYTES_PER_SEC_PER_MBPS, CertConf, DnsGlobalConf, DnsStrategy, DyLimitConf,
    FallbackAddr, FallbackConf, GeoConf, InvalidAccessConf, IpUserCacheConf, LimitConf, ListenConf,
    RulePathsConf, SogaPanelConf, SsSsrConf, TimeRange, TlsConf, TunnelConf, VmessConf,
    kb_to_bytes, mbps_to_bytes_per_sec, migrate_deprecated_keys, parse_dy_limit_duration,
};
pub use raw::{
    CliArgs, CliErrorKind, CliParseError, DEFAULT_BLOCK_LIST_PATH, DEFAULT_CONF,
    DEFAULT_CONFIG_PATH, DEFAULT_DNS_CONFIG_PATH, DEFAULT_ROUTES_PATH, DEFAULT_WHITE_LIST_PATH,
    EMBEDDED_DEFAULT_CONF, EXIT_CODE_CLI_ERROR, EXIT_CODE_CONFIG_ERROR, EXIT_CODE_OK, RawConf,
    SOGA_VERSION, is_dns_provider_env_key, parse_cli_args, resolve_soga_etc_path,
};
pub use redis_ip_limit::RedisIpLimitConf;
pub use redis_speed_limit::RedisSpeedLimitConf;
pub use redis_tcp_limit::RedisTcpLimitConf;

/// Aliases matching `docs/01-bin-common-config.md` type names.
pub type DnsConf = DnsGlobalConf;
pub type FileUrlConf = RulePathsConf;

/// Complete strongly-typed configuration of `soga v3.1.0` covering all 154 active settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Conf {
    pub auto_update: bool,
    pub nodes: Vec<NodeSpec>,
    pub soga_panel: SogaPanelConf,
    pub log: LogConf,
    pub rule_paths: RulePathsConf,
    pub dns: DnsGlobalConf,
    pub geo: GeoConf,
    pub redis_ip_limit: RedisIpLimitConf,
    pub redis_tcp_limit: RedisTcpLimitConf,
    pub redis_speed_limit: RedisSpeedLimitConf,
    pub access_log: AccessLogConf,
    pub ip_user_cache: IpUserCacheConf,
    pub panel: PanelConf,
    pub whmcs: WhmcsConf,
    pub listen: ListenConf,
    pub cert: CertConf,
    pub tls: TlsConf,
    pub limit: LimitConf,
    pub dy_limit: DyLimitConf,
    pub audit_sniff: AuditSniffConf,
    pub tunnel: TunnelConf,
    pub vmess: VmessConf,
    pub ss_ssr: SsSsrConf,
    pub fallback: FallbackConf,
}

impl Conf {
    /// Serialize the resolved configuration into pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Serialize the resolved configuration into TOML text.
    pub fn to_toml_string(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

/// Load configuration from disk (`cli.config_path`), OS environment variables, and CLI overrides.
///
/// If `cli.config_path` does not exist (`ErrorKind::NotFound`), it is treated as empty in memory
/// without creating any directories or files on disk (supporting `readOnlyRootFilesystem` containers).
pub fn load(cli: &CliArgs) -> Result<Conf> {
    // Verified: "2026-12-24 10:36:12 INFO load config /etc/soga/soga.conf" (conf/mod.rs:39)
    info!("load config {}", cli.config_path);

    let file_content = match std::fs::read_to_string(&cli.config_path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => {
            return Err(
                anyhow::Error::new(err).context(format!("read config {} failed", cli.config_path))
            );
        }
    };

    let env_vars: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();

    load_with_env(cli, file_content.as_deref(), &env_vars)
}

/// Pure, deterministic 8-stage configuration loader with explicit precedence:
/// `default.conf` < `soga.conf` (`file_content`) < `env_vars` < `cli.overrides` < `cli -b/-w/-d/-r`.
pub fn load_with_env(
    cli: &CliArgs,
    file_content: Option<&str>,
    env_vars: &[(String, String)],
) -> Result<Conf> {
    let mut raw = RawConf::new();

    // Stage 1: Parse soga.conf lines (missing file treated as empty in memory).
    if let Some(content) = file_content {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k_part, v_part)) = line.split_once('=') else {
                continue;
            };
            let key = k_part.trim();
            let val = v_part.trim().to_string();
            // Verified &: unknown keys in soga.conf are ignored silently
            raw.insert_if_known_or_dns(key, val);
        }
    }

    // Stage 2: Merge matching OS environment variables (case-insensitive DEFAULT_CONF + non-empty DNS_*).
    for (k, v) in env_vars {
        raw.insert_env_if_known(k, v);
    }

    // Stage 3: Merge dynamic CLI key overrides (-<key>=<val> / -DNS_*=<val>).
    for (k, v) in &cli.overrides {
        raw.insert_checked(k, v.clone())?;
    }

    // Stage 4: Strip inline " #" comments across all merged values.
    raw.strip_inline_comments();

    // Stage 5: Migrate all 11 deprecated configuration keys.
    migrate_deprecated_keys(&mut raw);

    // Stage 6: Parse, clamp, normalize, and validate all 154 active fields.
    let mut conf = Conf::from_raw(&raw)?;

    // Stage 7: Apply dedicated CLI path flags (-b / -w / -d / -r) at highest precedence.
    if let Some(ref p) = cli.block_list_file {
        conf.rule_paths.block_list_file = resolve_soga_etc_path(p);
    }
    if let Some(ref p) = cli.white_list_file {
        conf.rule_paths.white_list_file = resolve_soga_etc_path(p);
    }
    if let Some(ref p) = cli.dns_config_file {
        conf.rule_paths.dns_config_file = resolve_soga_etc_path(p);
    }
    if let Some(ref p) = cli.routes_file {
        conf.rule_paths.routes_file = resolve_soga_etc_path(p);
    }

    Ok(conf)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    const ALL_165_KEYS: &[&str] = &[
        // 154 active keys
        "auto_update",
        "soga_panel_url",
        "soga_panel_key",
        "log_level",
        "log_file_dir",
        "log_file_retention_days",
        "block_list_url",
        "white_list_url",
        "dns_config_url",
        "routes_url",
        "default_dns",
        "dns_cache_time",
        "dns_strategy",
        "geo_update_enable",
        "geo_update_interval",
        "geo_site_url",
        "geo_ip_url",
        "redis_ip_limit_enable",
        "redis_ip_limit_addr",
        "redis_ip_limit_password",
        "redis_ip_limit_db",
        "redis_ip_limit_tls",
        "redis_ip_limit_expiry",
        "redis_tcp_limit_enable",
        "redis_tcp_limit_addr",
        "redis_tcp_limit_password",
        "redis_tcp_limit_db",
        "redis_tcp_limit_tls",
        "redis_speed_limit_enable",
        "redis_speed_limit_addr",
        "redis_speed_limit_password",
        "redis_speed_limit_db",
        "redis_speed_limit_tls",
        "redis_speed_limit_sync_interval",
        "access_log_enable",
        "access_log_mode",
        "access_log_dir",
        "access_log_retention_hours",
        "access_log_clickhouse_addr",
        "access_log_clickhouse_tls",
        "access_log_clickhouse_database",
        "access_log_clickhouse_table",
        "access_log_clickhouse_user",
        "access_log_clickhouse_password",
        "access_log_clickhouse_batch_size",
        "access_log_clickhouse_auto_create",
        "ip_user_cache_time",
        "ip_user_cache_save_enable",
        "ip_user_cache_save_dir",
        "type",
        "sub_type",
        "api",
        "webapi_url",
        "webapi_key",
        "db_host",
        "db_port",
        "db_name",
        "db_user",
        "db_password",
        "db_max_idle_time",
        "db_max_idle_conn",
        "db_max_conn",
        "check_interval",
        "submit_interval",
        "random_interval_range",
        "whmcs_port",
        "whmcs_rate",
        "whmcs_net",
        "whmcs_tls",
        "whmcs_alter_id",
        "whmcs_ws_path",
        "whmcs_service_name",
        "whmcs_password",
        "whmcs_method",
        "whmcs_protocol",
        "whmcs_obfs",
        "listen",
        "tfo",
        "mptcp",
        "tcp_timeout",
        "udp_timeout",
        "auto_out_ip",
        "proxy_protocol",
        "udp_proxy_protocol",
        "force_proxy_protocol",
        "cert_mode",
        "cert_domain",
        "cert_key_length",
        "cert_file",
        "key_file",
        "dns_provider",
        "tls_alpn",
        "tls_min_version",
        "tls_max_version",
        "tls_prefer_server_cipher_suites",
        "tls_cipher_suites",
        "force_close_ssl",
        "node_speed_limit",
        "user_speed_limit",
        "user_conn_limit",
        "user_tcp_limit",
        "user_ip_limit_cidr_prefix_v4",
        "user_ip_limit_cidr_prefix_v6",
        "dy_limit_enable",
        "dy_limit_duration",
        "dy_limit_trigger_time",
        "dy_limit_trigger_speed",
        "dy_limit_speed",
        "dy_limit_time",
        "dy_limit_white_user_id",
        "forbidden_bit_torrent",
        "forbidden_ports",
        "ban_private_ip",
        "block_list_white_user_id",
        "domain_sniff",
        "sniff_redirect",
        "sniff_timeout",
        "detect_packet",
        "detect_packet_max_len",
        "submit_real_ip",
        "submit_alive_ip_min_traffic",
        "submit_traffic_min_traffic",
        "tunnel_enable",
        "tunnel_password",
        "tunnel_type",
        "tunnel_mux",
        "tunnel_mux_version",
        "tunnel_method",
        "tunnel_ws_path",
        "vmess_reduce_memory",
        "vmess_fallback_addr",
        "vmess_fallback_port",
        "vmess_auth_mode",
        "vmess_aead_invalid_access_enable",
        "vmess_aead_invalid_access_count",
        "vmess_aead_invalid_access_duration",
        "vmess_aead_invalid_access_forbidden_time",
        "ss_obfs_mode",
        "ss_invalid_access_enable",
        "ss_invalid_access_count",
        "ss_invalid_access_duration",
        "ss_invalid_access_forbidden_time",
        "mu_suffix",
        "mu_regex",
        "ss_obfs_udp",
        "ssr_cid_limit",
        "trojan_remote_addr",
        "trojan_remote_port",
        "anytls_fallback_addr",
        "anytls_fallback_port",
        "mieru_force_user_hint",
        "nodes",
        "node_id",
        "server_type",
        // 11 deprecated keys
        "webapi_mukey",
        "v2ray_reduce_memory",
        "v2ray_fallback_addr",
        "v2ray_fallback_port",
        "force_vmess_aead",
        "redis_enable",
        "redis_addr",
        "redis_password",
        "redis_db",
        "redis_tls",
        "conn_limit_expiry",
    ];

    #[test]
    fn embedded_default_conf_has_exact_165_keys_in_order() {
        assert_eq!(EMBEDDED_DEFAULT_CONF.len(), 3863);
        assert_eq!(ALL_165_KEYS.len(), 165);
        assert_eq!(DEFAULT_CONF.len(), 165);
        let keys: Vec<&str> = DEFAULT_CONF.keys().map(String::as_str).collect();
        assert_eq!(keys, ALL_165_KEYS);
    }

    #[test]
    fn default_values_and_normalizations() {
        let cli = CliArgs::default();
        let conf = load_with_env(&cli, Some("node_id=1"), &[]).expect("load defaults");

        assert!(!conf.auto_update);
        assert!(!conf.soga_panel.is_enabled());
        assert_eq!(conf.log.log_level, "info");
        assert_eq!(conf.log.log_file_dir, "/etc/soga");
        assert_eq!(conf.log.log_file_retention_days, 7);

        assert_eq!(conf.rule_paths.block_list_file, "/etc/soga/blockList");
        assert_eq!(conf.rule_paths.white_list_file, "/etc/soga/whiteList");
        assert_eq!(conf.rule_paths.dns_config_file, "/etc/soga/dns.yml");
        assert_eq!(conf.rule_paths.routes_file, "/etc/soga/routes.toml");

        assert!(conf.dns.default_dns.is_empty());
        assert_eq!(conf.dns.dns_cache_time, 10);
        assert_eq!(conf.dns.dns_strategy, DnsStrategy::Ipv4First);

        assert!(!conf.geo.geo_update_enable);
        assert_eq!(conf.geo.geo_update_interval, 24);
        assert!(conf.geo.geo_site_url.contains("dlc.dat"));
        assert!(conf.geo.geo_ip_url.contains("geoip.dat"));

        assert!(!conf.redis_ip_limit.enable);
        assert_eq!(conf.redis_ip_limit.expiry, 60);
        assert!(!conf.redis_tcp_limit.enable);
        assert!(!conf.redis_speed_limit.enable);
        assert_eq!(conf.redis_speed_limit.sync_interval, 5);

        assert!(!conf.access_log.enable);
        assert_eq!(conf.access_log.mode, "local");
        assert_eq!(conf.access_log.dir, "/etc/soga/access_log");
        assert_eq!(conf.access_log.retention_hours, 72);
        assert_eq!(conf.access_log.clickhouse_url, "");
        assert_eq!(conf.access_log.clickhouse_database, "default");
        assert_eq!(conf.access_log.clickhouse_table, "access_log");
        assert_eq!(conf.access_log.clickhouse_user, "default");
        assert_eq!(conf.access_log.clickhouse_batch_size, 1000);
        assert!(conf.access_log.clickhouse_auto_create);

        assert_eq!(conf.ip_user_cache.time, 24);
        assert!(conf.ip_user_cache.save_enable);
        assert_eq!(conf.ip_user_cache.save_dir, "/etc/soga/");

        assert_eq!(conf.panel.panel_type, PanelType::SspanelUim);
        assert_eq!(conf.panel.api, ApiType::Webapi);
        assert_eq!(conf.panel.db_port, 3306);
        assert_eq!(conf.panel.db_user, "root");
        assert_eq!(conf.panel.db_max_idle_time, 480);
        assert_eq!(conf.panel.db_max_idle_conn, 4);
        assert_eq!(conf.panel.db_max_conn, 4);
        assert_eq!(conf.panel.check_interval, 60);
        assert_eq!(conf.panel.submit_interval, 60);
        assert_eq!(conf.panel.random_interval_range, 10);
        assert_eq!(conf.whmcs.port, 80);
        assert_eq!(conf.whmcs.rate, 1.0);
        assert_eq!(conf.whmcs.net, "tcp");
        assert_eq!(conf.whmcs.alter_id, 2);
        assert_eq!(conf.whmcs.ws_path, "/");

        assert_eq!(conf.listen.tcp_timeout, 120);
        assert_eq!(conf.listen.udp_timeout, 2);
        assert_eq!(conf.cert.cert_mode, "http");
        assert_eq!(conf.cert.cert_key_length, "");
        assert_eq!(conf.tls.tls_alpn, vec!["h2", "http/1.1"]);
        assert!(conf.tls.tls_prefer_server_cipher_suites);

        assert_eq!(conf.limit.user_ip_limit_cidr_prefix_v4, 32);
        assert_eq!(conf.limit.user_ip_limit_cidr_prefix_v6, 128);

        assert_eq!(conf.dy_limit.trigger_time, 60);
        assert_eq!(conf.dy_limit.trigger_speed, 100.0);
        assert_eq!(conf.dy_limit.speed, 30.0);
        assert_eq!(conf.dy_limit.time, 600);

        assert_eq!(conf.audit_sniff.domain_sniff, vec!["tls", "http", "quic"]);
        assert_eq!(conf.audit_sniff.sniff_timeout, 500);
        assert_eq!(conf.audit_sniff.detect_packet_max_len, 4096);

        assert_eq!(conf.tunnel.tunnel_type, "ws-tunnel");
        assert_eq!(conf.tunnel.mux_version, "v1");
        assert_eq!(conf.tunnel.method, "aes-128-gcm");
        assert_eq!(conf.tunnel.ws_path, "/");

        assert_eq!(conf.vmess.auth_mode, "auto");
        assert_eq!(conf.vmess.aead_invalid_access.count, 30);
        assert_eq!(conf.vmess.aead_invalid_access.duration, 60);
        assert_eq!(conf.vmess.aead_invalid_access.forbidden_time, 600);

        assert_eq!(conf.ss_ssr.ss_obfs_mode, "relaxed");
        assert_eq!(conf.ss_ssr.mu_suffix, "microsoft.com");
        assert_eq!(conf.ss_ssr.mu_regex, "%5m%id.%suffix");
        assert!(conf.ss_ssr.ssr_cid_limit);

        assert_eq!(conf.nodes, vec![NodeSpec::new(1, ServerType::Vmess)]);
    }

    #[test]
    fn missing_config_file_is_treated_as_empty_in_memory() {
        let cli = parse_cli_args([
            "soga",
            "-c",
            "/nonexistent/readonly/dir/soga.conf",
            "-nodes=vless:42",
        ])
        .unwrap();
        let conf = load(&cli).expect("missing file should not fail or touch disk");
        assert_eq!(conf.nodes, vec![NodeSpec::new(42, ServerType::Vless)]);
        assert!(!std::path::Path::new("/nonexistent/readonly/dir/soga.conf").exists());
    }

    #[test]
    fn precedence_pyramid_default_lt_file_lt_env_lt_cli_lt_dedicated_flags() {
        let cli = parse_cli_args([
            "soga",
            "-c",
            "custom.conf",
            "-b",
            "my_block",
            "-w",
            "/opt/white",
            "-d",
            "dns_custom.yml",
            "-r",
            "/var/routes.toml",
            "-log_level=error",
            "-nodes=trojan:9",
        ])
        .unwrap();

        assert_eq!(cli.config_path, "/etc/soga/custom.conf");

        let file = "
            log_level=warn
            check_interval=15
            nodes=v2ray:1
            webapi_url=https://panel.example.com
        ";
        let env = vec![
            ("LOG_LEVEL".to_string(), "debug".to_string()),
            ("CHECK_INTERVAL".to_string(), "30".to_string()),
            ("NODES".to_string(), "vless:5".to_string()),
            ("UNRELATED_SYSTEM_PATH".to_string(), "/usr/bin".to_string()),
        ];

        let conf = load_with_env(&cli, Some(file), &env).unwrap();
        // CLI overrides env and file
        assert_eq!(conf.log.log_level, "error");
        assert_eq!(conf.nodes, vec![NodeSpec::new(9, ServerType::Trojan)]);
        // Env overrides file
        assert_eq!(conf.panel.check_interval, 30);
        // File overrides default (and trailing '/' appended to webapi_url)
        assert_eq!(conf.panel.webapi_url, "https://panel.example.com/");
        // Dedicated path flags override defaults with /etc/soga/ resolution
        assert_eq!(conf.rule_paths.block_list_file, "/etc/soga/my_block");
        assert_eq!(conf.rule_paths.white_list_file, "/opt/white");
        assert_eq!(conf.rule_paths.dns_config_file, "/etc/soga/dns_custom.yml");
        assert_eq!(conf.rule_paths.routes_file, "/var/routes.toml");
    }

    #[test]
    fn inline_comment_stripping_preserves_unspaced_hashes() {
        let file = "
            node_id=7 # inline comment after space
            db_password=pa#ss#word # trailing note
            block_list_url=https://example.com/list#frag   # url comment
        ";
        let conf = load_with_env(&CliArgs::default(), Some(file), &[]).unwrap();
        assert_eq!(conf.nodes, vec![NodeSpec::new(7, ServerType::Vmess)]);
        assert_eq!(conf.panel.db_password, "pa#ss#word");
        assert_eq!(
            conf.rule_paths.block_list_url,
            "https://example.com/list#frag"
        );
    }

    #[test]
    fn whitelist_validation_ignores_unknown_file_keys_and_rejects_cli_overrides() {
        // Verified (foo_bar_baz=1 in soga.conf starts normally;)
        let conf = load_with_env(
            &CliArgs::default(),
            Some("prometheus_enable=true\nnode_id=1"),
            &[],
        )
        .expect("unknown key in soga.conf is ignored");
        assert_eq!(conf.nodes, vec![NodeSpec::new(1, ServerType::Vmess)]);

        let mut cli = CliArgs::default();
        cli.overrides
            .push(("pprof_port".to_string(), "21010".to_string()));
        let err2 = load_with_env(&cli, Some("node_id=1"), &[]).unwrap_err();
        assert_eq!(
            err2.to_string(),
            "config key pprof_port is not in default.conf"
        );
    }

    #[test]
    fn dns_provider_dynamic_env_and_file_and_cli_capture() {
        assert!(is_dns_provider_env_key("DNS_CF_Token"));
        assert!(is_dns_provider_env_key("dns_Ali_Key"));
        assert!(!is_dns_provider_env_key("DNS_"));
        assert!(!is_dns_provider_env_key("dns_provider"));
        assert!(!is_dns_provider_env_key("dns_cache_time"));
        assert!(!is_dns_provider_env_key("dns_strategy"));
        assert!(!is_dns_provider_env_key("dns_config_url"));

        let cli = parse_cli_args([
            "soga",
            "-DNS_CF_Account_ID=cli_acc",
            "--DNS_DP_Id",
            "9988",
            "-nodes=vless:1",
        ])
        .unwrap();

        let file = "
            dns_provider=dns_cf
            DNS_CF_Token=file_tok # comment
            DNS_CF_Email=admin@example.com
        ";
        let env = vec![
            ("DNS_CF_Token".to_string(), "env_tok".to_string()),
            ("DNS_Empty_Ignored".to_string(), String::new()),
        ];

        let conf = load_with_env(&cli, Some(file), &env).unwrap();
        assert_eq!(conf.cert.dns_provider, "dns_cf");
        assert_eq!(
            conf.cert.dns_env.get("CF_Token").map(String::as_str),
            Some("env_tok")
        );
        assert_eq!(
            conf.cert.dns_env.get("CF_Email").map(String::as_str),
            Some("admin@example.com")
        );
        assert_eq!(
            conf.cert.dns_env.get("CF_Account_ID").map(String::as_str),
            Some("cli_acc")
        );
        assert_eq!(
            conf.cert.dns_env.get("DP_Id").map(String::as_str),
            Some("9988")
        );
        assert!(!conf.cert.dns_env.contains_key("Empty_Ignored"));
        assert!(!conf.cert.dns_env.contains_key("provider"));
    }

    #[test]
    fn all_11_deprecated_key_migrations_work_with_proper_precedence() {
        // Case A: legacy keys active and new keys unset
        let legacy_file = "
            node_id=1
            webapi_mukey=legacy_secret
            v2ray_reduce_memory=true
            v2ray_fallback_addr=127.0.0.1
            v2ray_fallback_port=8080
            force_vmess_aead=true
            redis_enable=true
            redis_addr=10.0.0.5:6379
            redis_password=rpass
            redis_db=3
            redis_tls=true
            conn_limit_expiry=120
        ";
        let conf = load_with_env(&CliArgs::default(), Some(legacy_file), &[]).unwrap();
        assert_eq!(conf.panel.webapi_key, "legacy_secret");
        assert!(conf.vmess.reduce_memory);
        assert_eq!(conf.vmess.fallback.addr, "127.0.0.1");
        assert_eq!(conf.vmess.fallback.port, 8080);
        assert_eq!(conf.vmess.auth_mode, "aead");
        assert!(conf.redis_ip_limit.enable);
        assert_eq!(conf.redis_ip_limit.addr, "10.0.0.5:6379");
        assert_eq!(conf.redis_ip_limit.password, "rpass");
        assert_eq!(conf.redis_ip_limit.db, 3);
        assert!(conf.redis_ip_limit.tls);
        assert_eq!(conf.redis_ip_limit.expiry, 120);

        // Case B: new keys already set -> legacy keys do not clobber webapi_key, fallback, or redis_ip_limit_*
        let coexist_file = "
            node_id=1
            webapi_key=new_secret
            webapi_mukey=old_secret
            vmess_fallback_addr=192.168.1.1
            v2ray_fallback_addr=127.0.0.1
            vmess_fallback_port=8443
            v2ray_fallback_port=8080
            redis_ip_limit_enable=true
            redis_ip_limit_addr=10.10.10.10:6380
            redis_ip_limit_db=1
            redis_ip_limit_expiry=90
            redis_enable=true
            redis_addr=127.0.0.1:6379
            redis_db=9
            conn_limit_expiry=30
        ";
        let conf2 = load_with_env(&CliArgs::default(), Some(coexist_file), &[]).unwrap();
        assert_eq!(conf2.panel.webapi_key, "new_secret");
        assert_eq!(conf2.vmess.fallback.addr, "192.168.1.1");
        assert_eq!(conf2.vmess.fallback.port, 8443);
        assert!(conf2.redis_ip_limit.enable);
        assert_eq!(conf2.redis_ip_limit.addr, "10.10.10.10:6380");
        assert_eq!(conf2.redis_ip_limit.db, 1);
        assert_eq!(conf2.redis_ip_limit.expiry, 90);

        // Case C: v2ray_reduce_memory=TRUE and force_vmess_aead=True unconditionally overwrite new keys;
        // redis_enable=TRUE overwrites all 5 redis_ip_limit_* keys when redis_ip_limit_enable != "true";
        // boolean parsing strictly matches case-insensitive "true" (rejecting "1", "yes", "on").
        let overwrite_file = "
            node_id=1
            vmess_reduce_memory=false
            v2ray_reduce_memory=TRUE
            vmess_auth_mode=md5
            force_vmess_aead=True
            redis_ip_limit_enable=false
            redis_ip_limit_addr=10.10.10.10:6380
            redis_ip_limit_db=7
            redis_ip_limit_expiry=99
            redis_enable=TRUE
            redis_addr=127.0.0.1:6379
            redis_db=2
            conn_limit_expiry=45
            tfo=TRUE
            mptcp=1
            auto_out_ip=yes
            proxy_protocol=on
        ";
        let conf3 = load_with_env(&CliArgs::default(), Some(overwrite_file), &[]).unwrap();
        assert!(conf3.vmess.reduce_memory);
        assert_eq!(conf3.vmess.auth_mode, "aead");
        assert!(conf3.redis_ip_limit.enable);
        assert_eq!(conf3.redis_ip_limit.addr, "127.0.0.1:6379");
        assert_eq!(conf3.redis_ip_limit.db, 2);
        assert_eq!(conf3.redis_ip_limit.expiry, 45);
        assert!(conf3.listen.tfo);
        assert!(!conf3.listen.mptcp);
        assert!(!conf3.listen.auto_out_ip);
        assert!(!conf3.listen.proxy_protocol);
    }

    #[test]
    fn cli_argument_state_machine_edge_cases() {
        // -v, --version, -version, -v=false
        let v1 = parse_cli_args(["soga", "-v"]).unwrap();
        assert!(v1.version);
        assert_eq!(v1.version_exit_code(), Some(0));

        let v2 = parse_cli_args(["soga", "--version"]).unwrap();
        assert!(v2.version);

        let v3 = parse_cli_args(["soga", "-version"]).unwrap();
        assert!(v3.version);

        let v4 = parse_cli_args(["soga", "-v", "-v=false"]).unwrap();
        assert!(!v4.version);
        assert_eq!(v4.version_exit_code(), None);

        let v5 = parse_cli_args(["soga", "--version=true"]).unwrap();
        assert!(v5.version);

        // -worker-threads & --worker-threads
        let wt = parse_cli_args(["soga", "--worker-threads=16"]).unwrap();
        assert_eq!(wt.worker_threads, Some(16));
        let wt2 = parse_cli_args(["soga", "-worker-threads", "8"]).unwrap();
        assert_eq!(wt2.worker_threads, Some(8));

        let wt_err = parse_cli_args(["soga", "-worker-threads", "abc"]).unwrap_err();
        assert_eq!(wt_err.exit_code(), 2);
        assert!(matches!(
            wt_err.kind,
            CliErrorKind::InvalidWorkerThreads { .. }
        ));
        assert!(wt_err.to_string().starts_with("invalid -worker-threads: abc"));

        // Unknown flags without a value consume next arg first and report "flag needs an argument"
        let missing_h = parse_cli_args(["soga", "-h"]).unwrap_err();
        assert_eq!(missing_h.exit_code(), 2);
        assert_eq!(
            missing_h.kind,
            CliErrorKind::MissingValue {
                flag: "h".to_string()
            }
        );
        assert_eq!(missing_h.to_string(), "flag needs an argument: -h");

        let missing_help = parse_cli_args(["soga", "--help"]).unwrap_err();
        assert_eq!(missing_help.exit_code(), 2);
        assert_eq!(missing_help.to_string(), "flag needs an argument: -help");

        let missing_cap_v = parse_cli_args(["soga", "-V"]).unwrap_err();
        assert_eq!(missing_cap_v.exit_code(), 2);
        assert_eq!(missing_cap_v.to_string(), "flag needs an argument: -V");

        let missing_x = parse_cli_args(["soga", "--x"]).unwrap_err();
        assert_eq!(missing_x.exit_code(), 2);
        assert_eq!(missing_x.to_string(), "flag needs an argument: -x");

        // Unknown flags WITH a value (inline =val or following arg) report "flag provided but not defined"
        let undef_eq = parse_cli_args(["soga", "--x=1"]).unwrap_err();
        assert_eq!(undef_eq.exit_code(), 2);
        assert_eq!(
            undef_eq.kind,
            CliErrorKind::UndefinedFlag {
                flag: "x".to_string()
            }
        );
        assert_eq!(undef_eq.to_string(), "flag provided but not defined: -x");

        let undef_arg = parse_cli_args(["soga", "-h", "foo"]).unwrap_err();
        assert_eq!(undef_arg.exit_code(), 2);
        assert_eq!(undef_arg.to_string(), "flag provided but not defined: -h");

        // Missing value
        let missing = parse_cli_args(["soga", "-c"]).unwrap_err();
        assert_eq!(missing.exit_code(), 2);
        assert_eq!(
            missing.kind,
            CliErrorKind::MissingValue {
                flag: "c".to_string()
            }
        );
        assert_eq!(missing.to_string(), "flag needs an argument: -c");

        // "--" stops flag parsing
        let stopped = parse_cli_args(["soga", "-v=false", "--", "--unknown-ignored"]).unwrap();
        assert!(!stopped.version);
    }

    #[test]
    fn nodes_dsl_parsing_deduplication_and_hysteria_vs_hysteria2() {
        let (nodes, used_nodes) = parse_nodes_spec(
            "v2ray:1,2,1; vmess:2,3 ; vless:+4; trojan:5; ss:6; shadowsocks:6,7; ssr:8; shadowsocksr:9; hysteria:10; anytls:11; mieru:12; socks:13;",
            "trojan",
            "999",
        )
        .unwrap();
        assert!(used_nodes);
        assert_eq!(
            nodes,
            vec![
                NodeSpec::new(1, ServerType::Vmess),
                NodeSpec::new(2, ServerType::Vmess),
                NodeSpec::new(3, ServerType::Vmess),
                NodeSpec::new(4, ServerType::Vless),
                NodeSpec::new(5, ServerType::Trojan),
                NodeSpec::new(6, ServerType::Ss),
                NodeSpec::new(7, ServerType::Ss),
                NodeSpec::new(8, ServerType::Ssr),
                NodeSpec::new(9, ServerType::Ssr),
                NodeSpec::new(10, ServerType::Hysteria),
                NodeSpec::new(11, ServerType::Anytls),
                NodeSpec::new(12, ServerType::Mieru),
                NodeSpec::new(13, ServerType::Socks),
            ]
        );

        // Same node_id across different protocols coexists!
        let (multi_proto, _) = parse_nodes_spec("vless:1;trojan:1", "", "").unwrap();
        assert_eq!(
            multi_proto,
            vec![
                NodeSpec::new(1, ServerType::Vless),
                NodeSpec::new(1, ServerType::Trojan),
            ]
        );

        // "hysteria2" is rejected in soga.conf (from_config_str), accepted in panel responses (from_loose_str)
        let hy2_err = parse_nodes_spec("hysteria2:1", "", "").unwrap_err();
        assert_eq!(hy2_err.to_string(), "unknown server type 'hysteria2'");
        assert_eq!(
            ServerType::from_loose_str("hysteria2").unwrap(),
            ServerType::Hysteria
        );

        // Fallback to server_type + node_id (accepting 0 as in soga, skipping negative/invalid tokens, deduplicating)
        let (fallback_nodes, used_nodes_fb) =
            parse_nodes_spec("", "Shadowsocks", "0, 10, -5, abc, 20, 10").unwrap();
        assert!(!used_nodes_fb);
        assert_eq!(
            fallback_nodes,
            vec![
                NodeSpec::new(0, ServerType::Ss),
                NodeSpec::new(10, ServerType::Ss),
                NodeSpec::new(20, ServerType::Ss),
            ]
        );

        // Empty or all-invalid node_id fails with exact message (verified against soga `-node_id=` / `bad.conf`)
        let empty_err = parse_nodes_spec("", "v2ray", " , not_a_number ").unwrap_err();
        assert_eq!(
            empty_err.to_string(),
            "no node configured, please set node_id or nodes"
        );

        // Malformed nodes items
        assert_eq!(
            parse_nodes_spec("vless", "", "").unwrap_err().to_string(),
            "invalid nodes item 'vless', expected type:id,id"
        );
        assert_eq!(
            parse_nodes_spec("vless:", "", "").unwrap_err().to_string(),
            "invalid nodes item 'vless:', expected type:id,id"
        );
        assert_eq!(
            parse_nodes_spec("vless: , ", "", "")
                .unwrap_err()
                .to_string(),
            "invalid nodes item 'vless: ,', expected type:id,id"
        );
        assert_eq!(
            parse_nodes_spec("vless:1,-2", "", "")
                .unwrap_err()
                .to_string(),
            "invalid node id '-2' in nodes item 'vless:1,-2'"
        );
    }

    #[test]
    fn cert_key_length_panel_api_and_dy_limit_validations() {
        for valid in ["", "ec-256", "EC-384"] {
            let conf = load_with_env(
                &CliArgs::default(),
                Some(&format!("node_id=1\ncert_key_length={valid}")),
                &[],
            )
            .unwrap();
            assert_eq!(conf.cert.cert_key_length, valid.to_ascii_lowercase());
        }

        let err = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\ncert_key_length=2048"),
            &[],
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid cert_key_length '2048', must be ec-256 or ec-384"
        );

        let panel_err =
            load_with_env(&CliArgs::default(), Some("node_id=1\ntype=unknown"), &[]).unwrap_err();
        assert_eq!(panel_err.to_string(), "unknown panel type 'unknown'");

        let api_err =
            load_with_env(&CliArgs::default(), Some("node_id=1\napi=grpc"), &[]).unwrap_err();
        assert_eq!(
            api_err.to_string(),
            "unknown api 'grpc', expected webapi or db"
        );

        let dy_ok = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\ndy_limit_duration=19:00-23:30, 00:00-24:00\ndy_limit_trigger_time=2"),
            &[],
        )
        .unwrap();
        assert_eq!(
            dy_ok.dy_limit.duration,
            vec![
                TimeRange {
                    start_min: 19 * 60,
                    end_min: 23 * 60 + 30
                },
                TimeRange {
                    start_min: 0,
                    end_min: 24 * 60
                },
            ]
        );
        // 1..=5 is clamped up to 5 seconds
        assert_eq!(dy_ok.dy_limit.trigger_time, 5);

        let dy_err = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\ndy_limit_duration=25:00-26:00"),
            &[],
        )
        .unwrap_err();
        assert_eq!(
            dy_err.to_string(),
            "invalid dy_limit_duration '25:00-26:00', expected HH:MM-HH:MM"
        );
    }

    #[test]
    fn cidr_clamping_speed_conversions_clickhouse_and_redis_auto_disable() {
        let file = "
            node_id=1
            user_ip_limit_cidr_prefix_v4=64
            user_ip_limit_cidr_prefix_v6=-1
            node_speed_limit=100
            user_speed_limit=-50
            detect_packet_max_len=0
            redis_ip_limit_enable=true
            redis_tcp_limit_enable=true
            redis_speed_limit_enable=true
            access_log_enable=true
            access_log_mode=clickhouse
            access_log_clickhouse_addr=ch.internal
            access_log_clickhouse_tls=true
        ";
        let conf = load_with_env(&CliArgs::default(), Some(file), &[]).unwrap();
        assert_eq!(conf.limit.user_ip_limit_cidr_prefix_v4, 32);
        assert_eq!(conf.limit.user_ip_limit_cidr_prefix_v6, 128);
        assert_eq!(conf.limit.node_speed_limit_bps(), 100 * 131_072);
        assert_eq!(conf.limit.user_speed_limit, 0.0);
        assert_eq!(conf.audit_sniff.detect_packet_max_len, 2048);

        // Empty redis_*_addr auto-disables all three Redis limiters
        assert!(!conf.redis_ip_limit.enable);
        assert!(!conf.redis_tcp_limit.enable);
        assert!(!conf.redis_speed_limit.enable);

        // ClickHouse HTTPS URL normalization
        assert_eq!(
            conf.access_log.clickhouse_url,
            "https://ch.internal:8443"
        );

        // Verify CIDR masking with valid prefixes (v4 /24, v6 /64)
        let conf_cidr = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\nuser_ip_limit_cidr_prefix_v4=24\nuser_ip_limit_cidr_prefix_v6=64"),
            &[],
        )
        .unwrap();
        assert_eq!(
            conf_cidr
                .limit
                .mask_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 99))),
            IpAddr::V4(Ipv4Addr::new(192, 168, 10, 0))
        );
        assert_eq!(
            conf_cidr.limit.mask_ip(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 0xabcd, 0x0012, 0x1111, 0x2222, 0x3333, 0x4444
            ))),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xabcd, 0x0012, 0, 0, 0, 0))
        );

        // ClickHouse URL matrix
        assert_eq!(
            normalize_clickhouse_url("127.0.0.1", false),
            "http://127.0.0.1:8123"
        );
        assert_eq!(
            normalize_clickhouse_url("127.0.0.1:9000/", false),
            "http://127.0.0.1:9000"
        );
        assert_eq!(
            normalize_clickhouse_url("https://ch.example.com/", false),
            "https://ch.example.com:8443"
        );
        assert_eq!(
            normalize_clickhouse_url("http://ch.example.com/", true),
            "https://ch.example.com:8443"
        );
        assert_eq!(
            normalize_clickhouse_url("::1", false),
            "http://[::1]:8123"
        );
        assert_eq!(
            normalize_clickhouse_url("[::1]", true),
            "https://[::1]:8443"
        );
        assert_eq!(
            normalize_clickhouse_url("[::1]:9440", true),
            "https://[::1]:9440"
        );
        assert_eq!(normalize_clickhouse_url("false", false), "");
        assert_eq!(normalize_clickhouse_url("127.0.0.1:99999", false), "");
        assert_eq!(
            conf.access_log
                .parsed_clickhouse_url()
                .unwrap()
                .host_str(),
            Some("ch.internal")
        );

        // Verify JSON and TOML serialization round-trips cleanly
        let json = conf.to_json_pretty().unwrap();
        let from_json: Conf = serde_json::from_str(&json).unwrap();
        assert_eq!(from_json, conf);

        let toml_str = conf.to_toml_string().unwrap();
        let from_toml: Conf = toml::from_str(&toml_str).unwrap();
        assert_eq!(from_toml, conf);
    }

    #[test]
    fn all_10_panel_types_dns_strategies_and_false_sentinels_work() {
        for (name, expected) in [
            ("sspanel-uim", PanelType::SspanelUim),
            ("v2board", PanelType::V2board),
            ("xiaov2board", PanelType::Xiaov2board),
            ("xboard", PanelType::Xboard),
            ("whmcs", PanelType::Whmcs),
            ("proxypanel", PanelType::Proxypanel),
            ("dj", PanelType::Dj),
            ("ppanel", PanelType::Ppanel),
            ("v2raysocks", PanelType::V2raysocks),
            ("soga-v1", PanelType::SogaV1),
        ] {
            let parsed = PanelType::from_config_str(name).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), name);
        }

        assert_eq!(DnsStrategy::from_loose_str("ipv4_only"), DnsStrategy::Ipv4Only);
        assert_eq!(DnsStrategy::from_loose_str("ipv6_first"), DnsStrategy::Ipv6First);
        assert_eq!(DnsStrategy::from_loose_str("ipv6_only"), DnsStrategy::Ipv6Only);
        assert_eq!(DnsStrategy::from_loose_str("unknown"), DnsStrategy::Ipv4First);

        let file = "
            node_id=1
            log_file_dir=false
            access_log_dir=false
            access_log_mode=false
            access_log_clickhouse_database=false
            access_log_clickhouse_table=false
            access_log_clickhouse_user=false
            access_log_clickhouse_password=false
            ip_user_cache_save_dir=/var/cache/soga
            tls_alpn=
        ";
        let conf = load_with_env(&CliArgs::default(), Some(file), &[]).unwrap();
        assert_eq!(conf.log.log_file_dir, "");
        assert_eq!(conf.access_log.dir, "");
        assert_eq!(conf.access_log.mode, "local");
        assert_eq!(conf.access_log.clickhouse_database, "default");
        assert_eq!(conf.access_log.clickhouse_table, "access_log");
        assert_eq!(conf.access_log.clickhouse_user, "");
        assert_eq!(conf.access_log.clickhouse_password, "");
        assert_eq!(conf.ip_user_cache.save_dir, "/var/cache/soga/");
        assert!(conf.tls.tls_alpn.is_empty());
    }
}
