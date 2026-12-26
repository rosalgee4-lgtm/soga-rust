use md5::{Digest, Md5};
use serde::Deserialize;
use soga_config::ServerType;
use soga_proxy::{PanelCredential, ProxyUser};
use tracing::warn;
use uuid::Uuid;

use crate::serde_util::{de_f64, de_i64, de_opt_u32, de_str, de_u16};
use crate::{clamp_u32_f64, mbps_to_bps};

/// RFC 4122 DNS Namespace UUID (`6ba7b810-9dad-11d1-80b4-00c04fd430c8`) used by.
const DNS_NAMESPACE_BYTES: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawSspanelUser {
    #[serde(deserialize_with = "de_opt_u32")]
    pub id: Option<u32>,
    #[serde(deserialize_with = "de_str")]
    pub passwd: String,
    #[serde(deserialize_with = "de_str")]
    pub uuid: String,
    #[serde(deserialize_with = "de_u16")]
    pub port: u16,
    #[serde(deserialize_with = "de_str")]
    pub method: String,
    #[serde(deserialize_with = "de_str")]
    pub protocol: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    #[serde(deserialize_with = "de_i64")]
    pub is_multi_user: i64,
    #[serde(deserialize_with = "de_f64")]
    pub node_speedlimit: f64,
    #[serde(deserialize_with = "de_f64")]
    pub node_connector: f64,
}

/// Derive a deterministic RFC 4122 UUID v3 (MD5 under DNS namespace) when an older SSPanel
/// database or `/mod_mu/users` payload lacks an explicit `uuid` column.
pub fn derive_sspanel_uuid_v3(user_id: u32, passwd: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(DNS_NAMESPACE_BYTES);
    hasher.update(format!("{user_id}-{passwd}").as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest);
    // Version 3 (MD5) & RFC 4122 variant 1
    bytes[6] = (bytes[6] & 0x0f) | 0x30;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).hyphenated().to_string()
}

/// Expand SSPanel single-port SSR `mu_regex` obfuscation host (`%5m%id.%suffix`, §6.4.2).
pub fn expand_mu_obfs_host(mu_regex: &str, mu_suffix: &str, user_id: u32, passwd: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(passwd.as_bytes());
    let digest = hasher.finalize();
    let md5_prefix5 = format!(
        "{:02x}{:02x}{:x}",
        digest[0],
        digest[1],
        (digest[2] >> 4) & 0x0f
    );
    mu_regex
        .replace("%5m", &md5_prefix5)
        .replace("%id", &user_id.to_string())
        .replace("%suffix", mu_suffix)
}

/// Convert raw SSPanel user records into [`ProxyUser`]s.
///
/// Single-port carrier accounts (`is_multi_user != 0`) are excluded from normal proxy users
/// in `Ss` and `Ssr` modes without incrementing the missing-credential skip counter.
pub fn convert_sspanel_users(
    server_type: ServerType,
    raw_users: Vec<RawSspanelUser>,
) -> Vec<ProxyUser> {
    let mut out = Vec::with_capacity(raw_users.len());
    let mut skipped = 0usize;

    for u in raw_users {
        if matches!(server_type, ServerType::Ss | ServerType::Ssr) && u.is_multi_user != 0 {
            continue;
        }

        let Some(id) = u.id else {
            skipped += 1;
            continue;
        };

        let credential = match server_type {
            ServerType::Vmess => {
                let uuid_str = if !u.uuid.trim().is_empty() {
                    u.uuid.trim().to_owned()
                } else if !u.passwd.is_empty() {
                    derive_sspanel_uuid_v3(id, &u.passwd)
                } else {
                    skipped += 1;
                    continue;
                };
                PanelCredential::Uuid(uuid_str)
            }
            ServerType::Trojan => {
                let secret = if !u.uuid.trim().is_empty() {
                    u.uuid.trim().to_owned()
                } else if !u.passwd.is_empty() {
                    derive_sspanel_uuid_v3(id, &u.passwd)
                } else {
                    skipped += 1;
                    continue;
                };
                PanelCredential::Password(secret)
            }
            ServerType::Ss | ServerType::Ssr => {
                if u.passwd.is_empty() {
                    skipped += 1;
                    continue;
                }
                PanelCredential::Password(u.passwd)
            }
            _ => {
                skipped += 1;
                continue;
            }
        };

        out.push(ProxyUser {
            id,
            speed_limit_bps: mbps_to_bps(u.node_speedlimit),
            device_limit: clamp_u32_f64(u.node_connector),
            tcp_limit: 0,
            credential,
        });
    }

    if skipped > 0 {
        warn!("skip {} users without id or credential", skipped);
    }

    out
}
