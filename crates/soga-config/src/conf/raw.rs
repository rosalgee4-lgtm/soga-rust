use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::sync::LazyLock;

use anyhow::{Result, bail};
use indexmap::IndexMap;

pub const EMBEDDED_DEFAULT_CONF: &str = include_str!("../default.conf");

/// Release version printed by `-v` / `--version`.
pub const SOGA_VERSION: &str = "3.1.0";

/// Default file paths under `/etc/soga/`.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/soga/soga.conf";
pub const DEFAULT_BLOCK_LIST_PATH: &str = "/etc/soga/blockList";
pub const DEFAULT_WHITE_LIST_PATH: &str = "/etc/soga/whiteList";
pub const DEFAULT_DNS_CONFIG_PATH: &str = "/etc/soga/dns.yml";
pub const DEFAULT_ROUTES_PATH: &str = "/etc/soga/routes.toml";

/// Process exit codes matching `soga-bin::main`.
pub const EXIT_CODE_OK: i32 = 0;
pub const EXIT_CODE_CONFIG_ERROR: i32 = 1;
pub const EXIT_CODE_CLI_ERROR: i32 = 2;

/// Parsed key-value whitelist and default values from `default.conf` (165 keys: 154 active + 11 deprecated).
pub static DEFAULT_CONF: LazyLock<IndexMap<String, String>> = LazyLock::new(|| {
    let mut map = IndexMap::with_capacity(176);
    for raw_line in EMBEDDED_DEFAULT_CONF.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        map.insert(key, val);
    }
    map
});

/// Prepend `"/etc/soga/"` whenever `p` does not start with `'/'`.
pub fn resolve_soga_etc_path(p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/etc/soga/{p}")
    }
}

/// Returns `true` if `k` is a dynamic ACME DNS provider credential key:
/// length >= 5, starts case-insensitively with `"dns_"`, and is not a fixed key in `DEFAULT_CONF`.
pub fn is_dns_provider_env_key(k: &str) -> bool {
    if k.len() < 5 {
        return false;
    }
    if !k.as_bytes()[..4].eq_ignore_ascii_case(b"dns_") {
        return false;
    }
    let lower = k.to_ascii_lowercase();
    !DEFAULT_CONF.contains_key(&lower)
}

/// Canonicalizes a dynamic `DNS_*` key's 4-byte prefix to `"DNS_"` while preserving the
/// exact case of `&k[4..]` (e.g. `"CF_Token"`, `"Ali_Key"`) as does.
fn canonical_dns_key(k: &str) -> String {
    format!("DNS_{}", &k[4..])
}

/// Parse a signed 64-bit decimal integer with `soga`'s exact fallback semantics:
/// optional leading `'+'` or `'-'` followed by ASCII digits; returns `0` on empty, invalid, or overflow.
pub(crate) fn parse_i64_or_zero(s: &str) -> i64 {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return 0;
    }
    trimmed.parse::<i64>().unwrap_or(0)
}

/// Merged untyped configuration map storing explicit overrides above `DEFAULT_CONF`.
#[derive(Clone, Debug, Default)]
pub struct RawConf {
    entries: IndexMap<String, String>,
}

impl RawConf {
    pub fn new() -> Self {
        Self {
            entries: IndexMap::new(),
        }
    }

    /// Insert a key-value pair from `soga.conf`, ignoring unknown keys as `soga` does.
    pub fn insert_if_known_or_dns(&mut self, raw_key: &str, value: String) {
        let lower = raw_key.to_ascii_lowercase();
        if DEFAULT_CONF.contains_key(&lower) {
            self.entries.insert(lower, value);
        } else if is_dns_provider_env_key(raw_key) {
            self.entries.insert(canonical_dns_key(raw_key), value);
        }
    }

    /// Insert a key-value pair from `cli.overrides`, enforcing the `DEFAULT_CONF` + `DNS_*` whitelist.
    pub fn insert_checked(&mut self, raw_key: &str, value: String) -> Result<()> {
        let lower = raw_key.to_ascii_lowercase();
        if DEFAULT_CONF.contains_key(&lower) {
            self.entries.insert(lower, value);
            Ok(())
        } else if is_dns_provider_env_key(raw_key) {
            self.entries.insert(canonical_dns_key(raw_key), value);
            Ok(())
        } else {
            bail!("config key {} is not in default.conf", lower);
        }
    }

    /// Merge an OS environment variable: only keys in `DEFAULT_CONF` (case-insensitive)
    /// or non-empty `DNS_*` credential keys are imported; unrelated OS variables (`PATH`, `HOME`, etc.) are ignored.
    pub fn insert_env_if_known(&mut self, raw_key: &str, value: &str) {
        let lower = raw_key.to_ascii_lowercase();
        if DEFAULT_CONF.contains_key(&lower) {
            self.entries.insert(lower, value.to_string());
        } else if is_dns_provider_env_key(raw_key) && !value.is_empty() {
            self.entries
                .insert(canonical_dns_key(raw_key), value.to_string());
        }
    }

    /// Overwrite a standard lowercased configuration key directly (used during deprecation migration).
    pub(crate) fn set_standard(&mut self, key: &str, value: String) {
        self.entries.insert(key.to_string(), value);
    }

    /// Strip inline `" #"` comments (space followed by `#`) and trailing whitespace from all values (`parse.rs:59..60`).
    /// Values containing `#` without a preceding space (such as passwords or URL fragments) remain intact.
    pub fn strip_inline_comments(&mut self) {
        for val in self.entries.values_mut() {
            if let Some(pos) = val.find(" #") {
                let trimmed_len = val[..pos].trim_end().len();
                val.truncate(trimmed_len);
            }
        }
    }

    /// Look up a key's explicit raw value if it was set by file, environment, or CLI (even if empty).
    pub fn get_explicit(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// Look up a key's explicit value only if it was set and is non-empty.
    pub fn get_explicit_non_empty(&self, key: &str) -> Option<&str> {
        self.entries
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Look up a key with `soga`'s scalar fallback rule ( ->):
    /// returns the explicit value if non-empty, otherwise falls back to `DEFAULT_CONF[key]`.
    pub fn get(&self, key: &str) -> &str {
        if let Some(v) = self.get_explicit_non_empty(key) {
            return v;
        }
        DEFAULT_CONF
            .get(key)
            .map(String::as_str)
            .unwrap_or_else(|| panic!("config key {key} is not in default.conf"))
    }

    /// Strict boolean parser: `true` if and only if the effective value matches `"true"` case-insensitively.
    pub fn get_bool(&self, key: &str) -> bool {
        self.get(key).trim().eq_ignore_ascii_case("true")
    }

    /// Signed 64-bit integer parser returning `0` on invalid or empty values.
    pub fn get_i64(&self, key: &str) -> i64 {
        parse_i64_or_zero(self.get(key))
    }

    /// Floating-point `f64` parser (`dec2flt`), returning `None` if invalid or `NaN`.
    pub fn get_f64_opt(&self, key: &str) -> Option<f64> {
        self.get(key)
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| !v.is_nan())
    }

    /// Comma-separated list parser: if explicitly present in `RawConf` (even as `""`),
    /// splits the explicit string; otherwise splits `DEFAULT_CONF[key]`. Each item is trimmed and empty items are skipped.
    pub fn get_list(&self, key: &str) -> Vec<String> {
        let raw_str = match self.entries.get(key) {
            Some(v) => v.as_str(),
            None => DEFAULT_CONF
                .get(key)
                .map(String::as_str)
                .unwrap_or_else(|| panic!("config key {key} is not in default.conf")),
        };
        split_comma_trimmed(raw_str)
    }

    /// Extract all non-empty dynamic `DNS_*` credentials with the 4-byte `"DNS_"` prefix stripped (`Conf::from_raw`).
    pub fn collect_dns_env(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for (k, v) in &self.entries {
            if !v.is_empty() && is_dns_provider_env_key(k) {
                out.insert(k[4..].to_string(), v.clone());
            }
        }
        out
    }
}

/// Split a string by `','`, trim each segment, and discard empty segments.
pub(crate) fn split_comma_trimmed(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Parsed command-line arguments matching `soga-bin::main`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliArgs {
    pub worker_threads: Option<usize>,
    pub version: bool,
    pub config_path: String,
    pub overrides: Vec<(String, String)>,
    pub block_list_file: Option<String>,
    pub white_list_file: Option<String>,
    pub dns_config_file: Option<String>,
    pub routes_file: Option<String>,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            worker_threads: None,
            version: false,
            config_path: DEFAULT_CONFIG_PATH.to_string(),
            overrides: Vec::new(),
            block_list_file: None,
            white_list_file: None,
            dns_config_file: None,
            routes_file: None,
        }
    }
}

impl CliArgs {
    /// Returns `Some(0)` if `-v` / `--version` is active, otherwise `None`.
    pub fn version_exit_code(&self) -> Option<i32> {
        if self.version {
            Some(EXIT_CODE_OK)
        } else {
            None
        }
    }
}

/// Categorized CLI argument parse failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliErrorKind {
    /// Flag requires an argument value (`"flag needs an argument: -{flag}"`).
    MissingValue { flag: String },
    /// `-worker-threads` value could not be parsed as `usize` (`"invalid -worker-threads: {value}: {reason}"`).
    InvalidWorkerThreads { value: String, reason: String },
    /// Unknown flag neither built-in, in `DEFAULT_CONF`, nor matching `DNS_*` (`"flag provided but not defined: -{flag}"`).
    UndefinedFlag { flag: String },
}

/// Error returned by [`parse_cli_args`], carrying process `exit_code = 2` (`EXIT_CODE_CLI_ERROR`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliParseError {
    pub kind: CliErrorKind,
    pub message: String,
    pub exit_code: i32,
}

impl CliParseError {
    pub fn missing_value(flag: impl Into<String>) -> Self {
        let flag = flag.into();
        let message = format!("flag needs an argument: -{flag}");
        Self {
            kind: CliErrorKind::MissingValue { flag },
            message,
            exit_code: EXIT_CODE_CLI_ERROR,
        }
    }

    pub fn invalid_worker_threads(value: impl Into<String>, reason: impl Into<String>) -> Self {
        let value = value.into();
        let reason = reason.into();
        let message = format!("invalid -worker-threads: {value}: {reason}");
        Self {
            kind: CliErrorKind::InvalidWorkerThreads { value, reason },
            message,
            exit_code: EXIT_CODE_CLI_ERROR,
        }
    }

    pub fn undefined_flag(flag: impl Into<String>) -> Self {
        let flag = flag.into();
        let message = format!("flag provided but not defined: -{flag}");
        Self {
            kind: CliErrorKind::UndefinedFlag { flag },
            message,
            exit_code: EXIT_CODE_CLI_ERROR,
        }
    }

    pub fn exit_code(&self) -> i32 {
        self.exit_code
    }
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliParseError {}

/// Go-`flag`-compatible CLI state machine.
///
/// Expects an iterator starting with `argv[0]` (the program name, as yielded by
/// `std::env::args()` or `std::env::args_os()`).
///
/// Supported syntax:
/// - `-v`, `--version`, `-version`, `-v=true`, `-v=false`, `--version=false`
/// - `-c <path>`, `-b <path>`, `-w <path>`, `-d <path>`, `-r <path>` (with `=` or space; relative paths prepend `"/etc/soga/"`)
/// - `-worker-threads <usize>`, `--worker-threads=<usize>`
/// - Any key in `DEFAULT_CONF` (case-insensitive) via `-<key>=<val>`, `--<key>=<val>`, `-<key> <val>`, `--<key> <val>`
/// - Any dynamic ACME DNS credential key matching [`is_dns_provider_env_key`] (`-DNS_*=<val>`, `--DNS_* <val>`)
/// - Stops flag scanning at `"--"`, `"-"`, or the first positional non-`'-'` argument.
pub fn parse_cli_args<I, S>(args: I) -> std::result::Result<CliArgs, CliParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut iter = args
        .into_iter()
        .map(|s| s.as_ref().to_string_lossy().into_owned());

    // Skip argv[0] (program name).
    let _ = iter.next();

    let mut cli = CliArgs::default();

    while let Some(arg) = iter.next() {
        let rest = if let Some(stripped) = arg.strip_prefix("--") {
            if stripped.is_empty() {
                // Bare "--" terminates flag parsing.
                break;
            }
            stripped
        } else if let Some(stripped) = arg.strip_prefix('-') {
            if stripped.is_empty() {
                // Bare "-" terminates flag parsing.
                break;
            }
            stripped
        } else {
            // Non-flag positional argument terminates flag parsing.
            break;
        };

        let (name, inline_val) = match rest.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (rest, None),
        };

        if name == "v" || name == "version" {
            cli.version = match inline_val {
                None => true,
                Some(v) => v == "true",
            };
            continue;
        }

        let val = match inline_val {
            Some(v) => v,
            None => iter
                .next()
                .ok_or_else(|| CliParseError::missing_value(name))?,
        };

        match name {
            "c" => {
                cli.config_path = resolve_soga_etc_path(&val);
            }
            "b" => {
                cli.block_list_file = Some(resolve_soga_etc_path(&val));
            }
            "w" => {
                cli.white_list_file = Some(resolve_soga_etc_path(&val));
            }
            "d" => {
                cli.dns_config_file = Some(resolve_soga_etc_path(&val));
            }
            "r" => {
                cli.routes_file = Some(resolve_soga_etc_path(&val));
            }
            "worker-threads" => match val.parse::<usize>() {
                Ok(threads) => cli.worker_threads = Some(threads),
                Err(e) => return Err(CliParseError::invalid_worker_threads(val, e.to_string())),
            },
            _ => {
                let lower = name.to_ascii_lowercase();
                if !DEFAULT_CONF.contains_key(&lower) && !is_dns_provider_env_key(name) {
                    return Err(CliParseError::undefined_flag(name));
                }
                cli.overrides.push((name.to_string(), val));
            }
        }
    }

    Ok(cli)
}
