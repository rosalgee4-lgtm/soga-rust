use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::RwLock;
use soga_common::http::{send_checked, try_default_client};
use soga_config::{Conf, GeoConf};
use soga_proxy::canonical_ip;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// V2Ray `Domain.Type` enumeration inside `dlc.dat` / `geosite.dat`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum GeoDomainType {
    /// `Type::Plain = 0` (`keyword:` substring match).
    #[default]
    Plain = 0,
    /// `Type::Regex = 1` (`regexp:` regular expression match).
    Regex = 1,
    /// `Type::RootDomain = 2` (`domain:` suffix match).
    RootDomain = 2,
    /// `Type::Full = 3` (`full:` exact domain match).
    Full = 3,
}

impl GeoDomainType {
    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Plain),
            1 => Some(Self::Regex),
            2 => Some(Self::RootDomain),
            3 => Some(Self::Full),
            _ => None,
        }
    }
}

/// Single parsed `Domain` entry from `GeoSite` (`dlc.dat` / `geosite.dat`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoDomainEntry {
    pub kind: GeoDomainType,
    pub value: String,
    /// Lowercased `@attr` keys attached to this domain entry.
    pub attrs: Vec<String>,
}

/// Sorted, merged closed-interval IPv4 (`(u32, u32)`) and IPv6 (`(u128, u128)`) lookup table.
///
/// Queries execute in $O(\log M)$ via `partition_point` binary search with zero heap allocations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpIntervalSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpIntervalSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn v4_intervals(&self) -> &[(u32, u32)] {
        &self.v4
    }

    pub fn v6_intervals(&self) -> &[(u128, u128)] {
        &self.v6
    }

    pub fn insert_v4_cidr(&mut self, addr: Ipv4Addr, prefix: u8) {
        let clamped = prefix.min(32);
        let raw = u32::from(addr);
        let (start, end) = if clamped == 0 {
            (0u32, u32::MAX)
        } else {
            let host_bits = 32 - clamped;
            let mask = !0u32 << host_bits;
            let net = raw & mask;
            (net, net | !mask)
        };
        self.v4.push((start, end));
    }

    pub fn insert_v6_cidr(&mut self, addr: Ipv6Addr, prefix: u8) {
        if let Some(mapped_v4) = addr.to_ipv4_mapped()
            && prefix >= 96
        {
            self.insert_v4_cidr(mapped_v4, prefix - 96);
            return;
        }
        let clamped = prefix.min(128);
        let raw = u128::from(addr);
        let (start, end) = if clamped == 0 {
            (0u128, u128::MAX)
        } else {
            let host_bits = 128 - clamped;
            let mask = !0u128 << host_bits;
            let net = raw & mask;
            (net, net | !mask)
        };
        self.v6.push((start, end));
    }

    pub fn insert_net(&mut self, net: IpNet) {
        match net {
            IpNet::V4(n4) => self.insert_v4_cidr(n4.addr(), n4.prefix_len()),
            IpNet::V6(n6) => self.insert_v6_cidr(n6.addr(), n6.prefix_len()),
        }
    }

    pub fn insert_ip(&mut self, ip: IpAddr) {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => self.insert_v4_cidr(v4, 32),
            IpAddr::V6(v6) => self.insert_v6_cidr(v6, 128),
        }
    }

    pub fn extend_from(&mut self, other: &Self) {
        self.v4.extend_from_slice(&other.v4);
        self.v6.extend_from_slice(&other.v6);
    }

    /// Sorts and merges overlapping or directly adjacent (`end + 1 == next.start`) intervals in place.
    pub fn finalize(&mut self) {
        if self.v4.len() > 1 {
            self.v4.sort_unstable_by_key(|&(s, _)| s);
            let mut merged = Vec::with_capacity(self.v4.len());
            let mut cur = self.v4[0];
            for &(s, e) in &self.v4[1..] {
                if s <= cur.1.saturating_add(1) {
                    cur.1 = cur.1.max(e);
                } else {
                    merged.push(cur);
                    cur = (s, e);
                }
            }
            merged.push(cur);
            self.v4 = merged;
        }

        if self.v6.len() > 1 {
            self.v6.sort_unstable_by_key(|&(s, _)| s);
            let mut merged = Vec::with_capacity(self.v6.len());
            let mut cur = self.v6[0];
            for &(s, e) in &self.v6[1..] {
                if s <= cur.1.saturating_add(1) {
                    cur.1 = cur.1.max(e);
                } else {
                    merged.push(cur);
                    cur = (s, e);
                }
            }
            merged.push(cur);
            self.v6 = merged;
        }
    }

    /// Built-in `geoip:private` interval set covering RFC 1918, loopback, link-local, CGNAT, ULA, and multicast.
    pub fn builtin_private() -> Self {
        let mut set = Self::new();
        for cidr in [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ] {
            let n: Ipv4Net = cidr.parse().expect("valid builtin IPv4 private CIDR");
            set.insert_v4_cidr(n.addr(), n.prefix_len());
        }
        for cidr in ["::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"] {
            let n: Ipv6Net = cidr.parse().expect("valid builtin IPv6 private CIDR");
            set.insert_v6_cidr(n.addr(), n.prefix_len());
        }
        set.finalize();
        set
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => self.contains_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.contains_v6(u128::from(v6)),
        }
    }

    #[inline]
    pub fn contains_v4(&self, addr: u32) -> bool {
        let idx = self.v4.partition_point(|&(start, _)| start <= addr);
        idx > 0 && addr <= self.v4[idx - 1].1
    }

    #[inline]
    pub fn contains_v6(&self, addr: u128) -> bool {
        let idx = self.v6.partition_point(|&(start, _)| start <= addr);
        idx > 0 && addr <= self.v6[idx - 1].1
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency hand-rolled Protobuf wire-format reader
// ---------------------------------------------------------------------------

struct ProtoCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoCursor<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    #[inline]
    fn read_varint(&mut self) -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        while shift < 64 {
            if self.pos >= self.buf.len() {
                bail!("truncated field");
            }
            let byte = self.buf[self.pos];
            self.pos += 1;
            result |= u64::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        bail!("bad varint")
    }

    #[inline]
    fn read_tag(&mut self) -> Result<(u32, u8)> {
        let raw = self.read_varint()?;
        let wire_type = (raw & 0x07) as u8;
        let field_num = u32::try_from(raw >> 3).map_err(|_| anyhow::anyhow!("bad varint"))?;
        if field_num == 0 {
            bail!("invalid protobuf field number 0");
        }
        Ok((field_num, wire_type))
    }

    #[inline]
    fn read_length_delimited(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.read_varint()?)
            .map_err(|_| anyhow::anyhow!("truncated field"))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("truncated field"))?;
        if end > self.buf.len() {
            bail!("truncated field");
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<()> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
            }
            1 => {
                let end = self
                    .pos
                    .checked_add(8)
                    .ok_or_else(|| anyhow::anyhow!("truncated field"))?;
                if end > self.buf.len() {
                    bail!("truncated field");
                }
                self.pos = end;
            }
            2 => {
                let _ = self.read_length_delimited()?;
            }
            5 => {
                let end = self
                    .pos
                    .checked_add(4)
                    .ok_or_else(|| anyhow::anyhow!("truncated field"))?;
                if end > self.buf.len() {
                    bail!("truncated field");
                }
                self.pos = end;
            }
            other => bail!("unsupported protobuf wire type {other}"),
        }
        Ok(())
    }
}

fn parse_domain_attribute(raw: &[u8]) -> Result<String> {
    let mut cur = ProtoCursor::new(raw);
    let mut key = String::new();
    while !cur.is_empty() {
        let (field, wt) = cur.read_tag()?;
        if field == 1 && wt == 2 {
            let b = cur.read_length_delimited()?;
            key = std::str::from_utf8(b)
                .context("invalid UTF-8 in GeoSite Domain.Attribute.key")?
                .trim()
                .to_ascii_lowercase();
        } else {
            cur.skip_field(wt)?;
        }
    }
    Ok(key)
}

fn parse_geosite_domain(raw: &[u8]) -> Result<Option<GeoDomainEntry>> {
    let mut cur = ProtoCursor::new(raw);
    let mut kind = GeoDomainType::Plain;
    let mut value = String::new();
    let mut attrs = Vec::new();

    while !cur.is_empty() {
        let (field, wt) = cur.read_tag()?;
        match (field, wt) {
            (1, 0) => {
                let v = cur.read_varint()?;
                if let Some(k) = GeoDomainType::from_u64(v) {
                    kind = k;
                }
            }
            (2, 2) => {
                let b = cur.read_length_delimited()?;
                value = std::str::from_utf8(b)
                    .context("invalid UTF-8 in GeoSite Domain.value")?
                    .trim()
                    .to_string();
            }
            (3, 2) => {
                let b = cur.read_length_delimited()?;
                let attr_key = parse_domain_attribute(b)?;
                if !attr_key.is_empty() {
                    attrs.push(attr_key);
                }
            }
            _ => cur.skip_field(wt)?,
        }
    }

    if value.is_empty() {
        return Ok(None);
    }
    Ok(Some(GeoDomainEntry { kind, value, attrs }))
}

/// Parses a complete V2Ray `dlc.dat` / `geosite.dat` (`GeoSiteList`) binary payload into an uppercase-keyed map.
pub fn parse_geosite_dat(bytes: &[u8]) -> Result<BTreeMap<String, Arc<Vec<GeoDomainEntry>>>> {
    let mut top = ProtoCursor::new(bytes);
    let mut map = BTreeMap::new();

    while !top.is_empty() {
        let (field, wt) = top.read_tag()?;
        if field != 1 || wt != 2 {
            top.skip_field(wt)?;
            continue;
        }

        let entry_bytes = top.read_length_delimited()?;
        let mut cur = ProtoCursor::new(entry_bytes);
        let mut code = String::new();
        let mut domains = Vec::new();

        while !cur.is_empty() {
            let (f, w) = cur.read_tag()?;
            match (f, w) {
                (1, 2) => {
                    let b = cur.read_length_delimited()?;
                    code = std::str::from_utf8(b)
                        .context("invalid UTF-8 in GeoSite.country_code")?
                        .trim()
                        .to_ascii_uppercase();
                }
                (2, 2) => {
                    let b = cur.read_length_delimited()?;
                    if let Some(d) = parse_geosite_domain(b)? {
                        domains.push(d);
                    }
                }
                _ => cur.skip_field(w)?,
            }
        }

        if !code.is_empty() {
            map.insert(code, Arc::new(domains));
        }
    }

    Ok(map)
}

fn parse_geoip_cidr(raw: &[u8], out: &mut IpIntervalSet) -> Result<()> {
    let mut cur = ProtoCursor::new(raw);
    let mut ip_bytes: Option<&[u8]> = None;
    let mut prefix: u32 = 0;

    while !cur.is_empty() {
        let (field, wt) = cur.read_tag()?;
        match (field, wt) {
            (1, 2) => {
                ip_bytes = Some(cur.read_length_delimited()?);
            }
            (2, 0) => {
                prefix = u32::try_from(cur.read_varint()?).unwrap_or(128);
            }
            _ => cur.skip_field(wt)?,
        }
    }

    if let Some(octets) = ip_bytes {
        match octets.len() {
            4 => {
                let arr: [u8; 4] = octets.try_into().unwrap();
                out.insert_v4_cidr(Ipv4Addr::from(arr), prefix.min(32) as u8);
            }
            16 => {
                let arr: [u8; 16] = octets.try_into().unwrap();
                out.insert_v6_cidr(Ipv6Addr::from(arr), prefix.min(128) as u8);
            }
            _ => {}
        }
    }

    Ok(())
}

/// Parses a complete V2Ray `geoip.dat` (`GeoIPList`) binary payload into an uppercase-keyed map of sorted `IpIntervalSet`s.
pub fn parse_geoip_dat(bytes: &[u8]) -> Result<BTreeMap<String, Arc<IpIntervalSet>>> {
    let mut top = ProtoCursor::new(bytes);
    let mut map = BTreeMap::new();

    while !top.is_empty() {
        let (field, wt) = top.read_tag()?;
        if field != 1 || wt != 2 {
            top.skip_field(wt)?;
            continue;
        }

        let entry_bytes = top.read_length_delimited()?;
        let mut cur = ProtoCursor::new(entry_bytes);
        let mut code = String::new();
        let mut intervals = IpIntervalSet::new();
        let mut inverse_match = false;

        while !cur.is_empty() {
            let (f, w) = cur.read_tag()?;
            match (f, w) {
                (1, 2) => {
                    let b = cur.read_length_delimited()?;
                    code = std::str::from_utf8(b)
                        .context("invalid UTF-8 in GeoIP.country_code")?
                        .trim()
                        .to_ascii_uppercase();
                }
                (2, 2) => {
                    let b = cur.read_length_delimited()?;
                    parse_geoip_cidr(b, &mut intervals)?;
                }
                (3, 0) => {
                    inverse_match = cur.read_varint()? != 0;
                }
                _ => cur.skip_field(w)?,
            }
        }

        if !code.is_empty() && !inverse_match {
            intervals.finalize();
            map.insert(code, Arc::new(intervals));
        }
    }

    Ok(map)
}

/// Splits a `geosite:<spec>` selector (e.g. `"google@cn@!ads"`) into `(UPPER_TAG, [(must_have: bool, lower_attr)])`.
pub fn parse_geosite_selector(spec: &str) -> (String, Vec<(bool, String)>) {
    let mut parts = spec.trim().split('@');
    let base_tag = parts.next().unwrap_or("").trim().to_ascii_uppercase();
    let mut filters = Vec::new();
    for raw_attr in parts {
        let a = raw_attr.trim();
        if a.is_empty() {
            continue;
        }
        if let Some(neg) = a.strip_prefix('!') {
            let neg = neg.trim().to_ascii_lowercase();
            if !neg.is_empty() {
                filters.push((false, neg));
            }
        } else {
            filters.push((true, a.to_ascii_lowercase()));
        }
    }
    (base_tag, filters)
}

/// Filters `entries` against parsed `@attr` / `@!attr` predicates.
pub fn filter_geosite_entries(
    entries: &[GeoDomainEntry],
    attr_filters: &[(bool, String)],
) -> Vec<GeoDomainEntry> {
    if attr_filters.is_empty() {
        return entries.to_vec();
    }
    entries
        .iter()
        .filter(|entry| {
            attr_filters.iter().all(|(must_have, key)| {
                let has = entry.attrs.iter().any(|a| a == key);
                if *must_have { has } else { !has }
            })
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Protobuf wire-format encoders (for roundtrip serialization & unit testing)
// ---------------------------------------------------------------------------

pub fn push_proto_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        if val < 0x80 {
            out.push(val as u8);
            break;
        }
        out.push(((val & 0x7F) as u8) | 0x80);
        val >>= 7;
    }
}

pub fn push_proto_bytes(out: &mut Vec<u8>, field_num: u32, payload: &[u8]) {
    let tag = (u64::from(field_num) << 3) | 2;
    push_proto_varint(out, tag);
    push_proto_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

pub fn encode_geosite_dat(sites: &[(&str, &[GeoDomainEntry])]) -> Vec<u8> {
    let mut top = Vec::new();
    for (code, entries) in sites {
        let mut gs_buf = Vec::new();
        push_proto_bytes(&mut gs_buf, 1, code.as_bytes());
        for d in *entries {
            let mut d_buf = Vec::new();
            push_proto_varint(&mut d_buf, (1 << 3) | 0);
            push_proto_varint(&mut d_buf, d.kind as u64);
            push_proto_bytes(&mut d_buf, 2, d.value.as_bytes());
            for attr in &d.attrs {
                let mut a_buf = Vec::new();
                push_proto_bytes(&mut a_buf, 1, attr.as_bytes());
                push_proto_bytes(&mut d_buf, 3, &a_buf);
            }
            push_proto_bytes(&mut gs_buf, 2, &d_buf);
        }
        push_proto_bytes(&mut top, 1, &gs_buf);
    }
    top
}

pub fn encode_geoip_dat(groups: &[(&str, &[IpNet])]) -> Vec<u8> {
    let mut top = Vec::new();
    for (code, nets) in groups {
        let mut g_buf = Vec::new();
        push_proto_bytes(&mut g_buf, 1, code.as_bytes());
        for net in *nets {
            let mut c_buf = Vec::new();
            match net {
                IpNet::V4(n4) => {
                    push_proto_bytes(&mut c_buf, 1, &n4.addr().octets());
                    push_proto_varint(&mut c_buf, (2 << 3) | 0);
                    push_proto_varint(&mut c_buf, u64::from(n4.prefix_len()));
                }
                IpNet::V6(n6) => {
                    push_proto_bytes(&mut c_buf, 1, &n6.addr().octets());
                    push_proto_varint(&mut c_buf, (2 << 3) | 0);
                    push_proto_varint(&mut c_buf, u64::from(n6.prefix_len()));
                }
            }
            push_proto_bytes(&mut g_buf, 2, &c_buf);
        }
        push_proto_bytes(&mut top, 1, &g_buf);
    }
    top
}

/// Shared lazy-loaded GeoIP / GeoSite store with background `.tmp` + `rename` auto-updater.
pub struct GeoStore {
    geosite_path: PathBuf,
    dlc_fallback_path: PathBuf,
    geoip_path: PathBuf,
    geo_conf: RwLock<GeoConf>,
    geosite_loaded: RwLock<bool>,
    geoip_loaded: RwLock<bool>,
    geosites: RwLock<BTreeMap<String, Arc<Vec<GeoDomainEntry>>>>,
    geoips: RwLock<BTreeMap<String, Arc<IpIntervalSet>>>,
    update_listeners: RwLock<Vec<Arc<dyn Fn() + Send + Sync>>>,
    http_client: Option<reqwest::Client>,
}

impl std::fmt::Debug for GeoStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoStore")
            .field("geosite_path", &self.geosite_path)
            .field("geoip_path", &self.geoip_path)
            .field("geosite_tags", &self.geosites.read().len())
            .field("geoip_tags", &self.geoips.read().len())
            .finish()
    }
}

impl GeoStore {
    pub fn from_conf(conf: &Conf) -> Arc<Self> {
        let base_dir = Path::new(&conf.rule_paths.dns_config_file)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/etc/soga"));
        let http_client = match try_default_client() {
            Ok(c) => Some(c),
            Err(e) => {
                warn!("create geo http client failed: {e}");
                None
            }
        };
        Self::with_dir_and_client(base_dir, conf.geo.clone(), http_client)
    }

    pub fn with_dir(dir: impl AsRef<Path>, geo_conf: GeoConf) -> Arc<Self> {
        Self::with_dir_and_client(dir, geo_conf, try_default_client().ok())
    }

    fn with_dir_and_client(
        dir: impl AsRef<Path>,
        geo_conf: GeoConf,
        http_client: Option<reqwest::Client>,
    ) -> Arc<Self> {
        let dir = dir.as_ref();
        Arc::new(Self {
            geosite_path: dir.join("geosite.dat"),
            dlc_fallback_path: dir.join("dlc.dat"),
            geoip_path: dir.join("geoip.dat"),
            geo_conf: RwLock::new(geo_conf),
            geosite_loaded: RwLock::new(false),
            geoip_loaded: RwLock::new(false),
            geosites: RwLock::new(BTreeMap::new()),
            geoips: RwLock::new(BTreeMap::new()),
            update_listeners: RwLock::new(Vec::new()),
            http_client,
        })
    }

    pub fn from_in_memory(
        geosite_bytes: Option<&[u8]>,
        geoip_bytes: Option<&[u8]>,
    ) -> Result<Arc<Self>> {
        let sites = match geosite_bytes {
            Some(b) => parse_geosite_dat(b)?,
            None => BTreeMap::new(),
        };
        let ips = match geoip_bytes {
            Some(b) => parse_geoip_dat(b)?,
            None => BTreeMap::new(),
        };
        Ok(Arc::new(Self {
            geosite_path: PathBuf::new(),
            dlc_fallback_path: PathBuf::new(),
            geoip_path: PathBuf::new(),
            geo_conf: RwLock::new(GeoConf {
                geo_update_enable: false,
                geo_update_interval: 24,
                geo_site_url: String::new(),
                geo_ip_url: String::new(),
            }),
            geosite_loaded: RwLock::new(true),
            geoip_loaded: RwLock::new(true),
            geosites: RwLock::new(sites),
            geoips: RwLock::new(ips),
            update_listeners: RwLock::new(Vec::new()),
            http_client: None,
        }))
    }

    pub fn update_conf(&self, conf: &Conf) {
        *self.geo_conf.write() = conf.geo.clone();
    }

    /// Registers a listener invoked whenever `geosite.dat` or `geoip.dat` is updated on disk.
    pub fn on_update(&self, callback: Arc<dyn Fn() + Send + Sync>) {
        self.update_listeners.write().push(callback);
    }

    fn ensure_geosite_loaded(&self) {
        if *self.geosite_loaded.read() {
            return;
        }
        let mut loaded_guard = self.geosite_loaded.write();
        if *loaded_guard {
            return;
        }

        let candidate = if self.geosite_path.exists() {
            Some(&self.geosite_path)
        } else if self.dlc_fallback_path.exists() {
            Some(&self.dlc_fallback_path)
        } else {
            None
        };

        if let Some(path) = candidate {
            match std::fs::read(path).and_then(|b| {
                parse_geosite_dat(&b)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            }) {
                Ok(parsed) => {
                    debug!(
                        path = %path.display(),
                        categories = parsed.len(),
                        "loaded GeoSite protobuf database"
                    );
                    *self.geosites.write() = parsed;
                }
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        error = %err,
                        "failed to parse GeoSite protobuf database"
                    );
                }
            }
        }
        *loaded_guard = true;
    }

    fn ensure_geoip_loaded(&self) {
        if *self.geoip_loaded.read() {
            return;
        }
        let mut loaded_guard = self.geoip_loaded.write();
        if *loaded_guard {
            return;
        }

        if self.geoip_path.exists() {
            match std::fs::read(&self.geoip_path).and_then(|b| {
                parse_geoip_dat(&b)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            }) {
                Ok(parsed) => {
                    debug!(
                        path = %self.geoip_path.display(),
                        countries = parsed.len(),
                        "loaded GeoIP protobuf database"
                    );
                    *self.geoips.write() = parsed;
                }
                Err(err) => {
                    warn!(
                        path = %self.geoip_path.display(),
                        error = %err,
                        "failed to parse GeoIP protobuf database"
                    );
                }
            }
        }
        *loaded_guard = true;
    }

    /// Resolves `geosite:<tag[@attr][@!neg_attr]>` into matching domain entries.
    pub fn lookup_geosite(&self, selector: &str) -> Vec<GeoDomainEntry> {
        self.ensure_geosite_loaded();
        let (tag, filters) = parse_geosite_selector(selector);
        let guard = self.geosites.read();
        let Some(entries) = guard.get(&tag) else {
            return Vec::new();
        };
        filter_geosite_entries(entries, &filters)
    }

    /// Resolves `geoip:<country_code>` (including built-in `PRIVATE`) into a sorted `IpIntervalSet`.
    pub fn lookup_geoip(&self, code: &str) -> Option<Arc<IpIntervalSet>> {
        let upper = code.trim().to_ascii_uppercase();
        if upper.is_empty() {
            return None;
        }
        self.ensure_geoip_loaded();
        if let Some(found) = self.geoips.read().get(&upper) {
            return Some(Arc::clone(found));
        }
        if upper == "PRIVATE" {
            return Some(Arc::new(IpIntervalSet::builtin_private()));
        }
        None
    }

    /// Clears cached memory maps and notifies dependent rule indexes (`dns`, `routes`, `audit`) to recompile.
    pub fn invalidate_and_notify(&self) {
        *self.geosite_loaded.write() = false;
        *self.geoip_loaded.write() = false;
        self.geosites.write().clear();
        self.geoips.write().clear();

        let listeners = self.update_listeners.read().clone();
        for cb in listeners {
            cb();
        }
    }

    async fn download_geosite_once(&self, client: &reqwest::Client, url: &str) -> Result<bool> {
        let url = url.trim();
        if url.is_empty() || self.geosite_path.as_os_str().is_empty() {
            return Ok(false);
        }
        let resp = send_checked(client.get(url)).await?;
        let bytes = resp.bytes().await?;
        if bytes.is_empty() {
            bail!("empty file");
        }
        let parsed =
            parse_geosite_dat(&bytes).context("downloaded geosite.dat failed Protobuf validation")?;
        write_atomic_file(&self.geosite_path, &bytes).await?;
        *self.geosites.write() = parsed;
        *self.geosite_loaded.write() = true;
        info!("update geosite data success");
        Ok(true)
    }

    async fn download_geoip_once(&self, client: &reqwest::Client, url: &str) -> Result<bool> {
        let url = url.trim();
        if url.is_empty() || self.geoip_path.as_os_str().is_empty() {
            return Ok(false);
        }
        let resp = send_checked(client.get(url)).await?;
        let bytes = resp.bytes().await?;
        if bytes.is_empty() {
            bail!("empty file");
        }
        let parsed =
            parse_geoip_dat(&bytes).context("downloaded geoip.dat failed Protobuf validation")?;
        write_atomic_file(&self.geoip_path, &bytes).await?;
        *self.geoips.write() = parsed;
        *self.geoip_loaded.write() = true;
        info!("update geoip data success");
        Ok(true)
    }

    fn notify_update_listeners(&self) {
        let listeners = self.update_listeners.read().clone();
        for cb in listeners {
            cb();
        }
    }

    /// Downloads `geo_site_url` -> `geosite.dat.tmp` -> validates Protobuf -> atomic `rename`,
    /// and `geo_ip_url` -> `geoip.dat.tmp` -> validates Protobuf -> atomic `rename`.
    pub async fn update_once(&self) -> Result<bool> {
        let cfg = self.geo_conf.read().clone();
        let client = match &self.http_client {
            Some(c) => c.clone(),
            None => try_default_client()?,
        };
        let mut any_updated = false;

        if self.download_geosite_once(&client, &cfg.geo_site_url).await? {
            any_updated = true;
        }
        if self.download_geoip_once(&client, &cfg.geo_ip_url).await? {
            any_updated = true;
        }

        if any_updated {
            self.notify_update_listeners();
        }
        Ok(any_updated)
    }

    async fn update_selected_logged(&self, fetch_geosite: bool, fetch_geoip: bool) {
        if !fetch_geosite && !fetch_geoip {
            return;
        }
        let cfg = self.geo_conf.read().clone();
        // Client creation failure was already reported once by `from_conf`;
        // Downloads are skipped without logging again.
        let Some(client) = self.http_client.clone() else {
            return;
        };

        let site_fut = async {
            if !fetch_geosite || cfg.geo_site_url.trim().is_empty() || self.geosite_path.as_os_str().is_empty() {
                return false;
            }
            let url = cfg.geo_site_url.trim();
            match self.download_geosite_once(&client, url).await {
                Ok(updated) => updated,
                Err(e) => {
                    // @:
                    warn!("download geosite url <{url}> failed: {}", format_download_error(&e));
                    false
                }
            }
        };

        let ip_fut = async {
            if !fetch_geoip || cfg.geo_ip_url.trim().is_empty() || self.geoip_path.as_os_str().is_empty() {
                return false;
            }
            let url = cfg.geo_ip_url.trim();
            match self.download_geoip_once(&client, url).await {
                Ok(updated) => updated,
                Err(e) => {
                    // @:
                    warn!("download geoip url <{url}> failed: {}", format_download_error(&e));
                    false
                }
            }
        };

        let (site_updated, ip_updated) = tokio::join!(site_fut, ip_fut);
        if site_updated || ip_updated {
            self.notify_update_listeners();
        }
    }

    /// Spawns the background GeoIP / GeoSite auto-updater loop.
    pub fn spawn_auto_updater(self: &Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            // Missing geo databases are fetched once on startup regardless of `geo_update_enable`
            // (expected: default `geo_update_enable=false` still logs `download geosite/geoip url <..> failed`);
            // `geo_update_enable` only gates the periodic refresh loop below.
            {
                let missing_geosite = !this.geosite_path.as_os_str().is_empty()
                    && !this.geosite_path.exists()
                    && !this.dlc_fallback_path.exists();
                let missing_geoip =
                    !this.geoip_path.as_os_str().is_empty() && !this.geoip_path.exists();
                this.update_selected_logged(missing_geosite, missing_geoip).await;
            }

            loop {
                let (enabled, hours) = {
                    let g = this.geo_conf.read();
                    (g.geo_update_enable, g.geo_update_interval.max(1) as u64)
                };
                let sleep_dur = if enabled {
                    Duration::from_secs(hours.saturating_mul(3600))
                } else {
                    Duration::from_secs(60)
                };

                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(sleep_dur) => {
                        if this.geo_conf.read().geo_update_enable {
                            this.update_selected_logged(true, true).await;
                        }
                    }
                }
            }
        })
    }
}

/// Formats a geo download error: full source chain joined by `": "`
/// with reqwest's `" for url (...)"` suffix removed
/// (e.g. `error sending request: client error (Connect): invalid peer certificate: UnknownIssuer`).
fn format_download_error(e: &anyhow::Error) -> String {
    let mut s = format!("{e:#}");
    if let Some(start) = s.find(" for url (")
        && let Some(rel_end) = s[start..].find(')')
    {
        s.replace_range(start..start + rel_end + 1, "");
    }
    s
}

async fn write_atomic_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));
    tokio::fs::write(&tmp_path, data).await?;
    tokio::fs::rename(&tmp_path, path).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hand_rolled_protobuf_geosite_with_attrs_and_geoip_v4_v6_binary_search() {
        let google_entries = vec![
            GeoDomainEntry {
                kind: GeoDomainType::RootDomain,
                value: "google.com".to_string(),
                attrs: vec![],
            },
            GeoDomainEntry {
                kind: GeoDomainType::Full,
                value: "dl.google.cn".to_string(),
                attrs: vec!["cn".to_string()],
            },
            GeoDomainEntry {
                kind: GeoDomainType::Plain,
                value: "pagead".to_string(),
                attrs: vec!["ads".to_string()],
            },
            GeoDomainEntry {
                kind: GeoDomainType::Regex,
                value: r"^.*\.googlevideo\.com$".to_string(),
                attrs: vec!["media".to_string()],
            },
        ];
        let raw_site = encode_geosite_dat(&[("google", &google_entries)]);

        let cn_nets: Vec<IpNet> = vec![
            "1.0.1.0/24".parse().unwrap(),
            "1.0.2.0/23".parse().unwrap(), // directly adjacent -> merges with 1.0.1.0/24!
            "240e::/20".parse().unwrap(),
        ];
        let raw_ip = encode_geoip_dat(&[("cn", &cn_nets)]);

        let store = GeoStore::from_in_memory(Some(&raw_site), Some(&raw_ip)).unwrap();

        // 1. All google entries
        assert_eq!(store.lookup_geosite("google").len(), 4);
        // 2. Attribute filter `google@cn`
        let cn_only = store.lookup_geosite("GOOGLE@cn");
        assert_eq!(cn_only.len(), 1);
        assert_eq!(cn_only[0].value, "dl.google.cn");
        // 3. Negated attribute filter `google@!ads@!cn`
        let non_cn_non_ads = store.lookup_geosite("google@!ads@!cn");
        assert_eq!(non_cn_non_ads.len(), 2);

        // 4. GeoIP merged interval binary search (v4 + v6 + builtin PRIVATE)
        let cn_set = store.lookup_geoip("cn").unwrap();
        // 1.0.1.0/24 + 1.0.2.0/23 merged into ONE contiguous closed interval [1.0.1.0, 1.0.3.255]!
        assert_eq!(cn_set.v4_intervals().len(), 1);
        assert!(cn_set.contains("1.0.1.1".parse().unwrap()));
        assert!(cn_set.contains("1.0.3.255".parse().unwrap()));
        assert!(!cn_set.contains("1.0.0.255".parse().unwrap()));
        assert!(!cn_set.contains("1.0.4.0".parse().unwrap()));
        assert!(cn_set.contains("240e:0100::1".parse().unwrap()));
        assert!(!cn_set.contains("2001:4860:4860::8888".parse().unwrap()));

        let priv_set = store.lookup_geoip("private").unwrap();
        assert!(priv_set.contains("192.168.1.50".parse().unwrap()));
        assert!(priv_set.contains("fd00::1234".parse().unwrap()));
        assert!(!priv_set.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn test_format_download_error_strips_url_and_joins_source_chain() {
        let err = anyhow::anyhow!("invalid peer certificate: UnknownIssuer")
            .context("client error (Connect)")
            .context("error sending request for url (https://github.com/v2fly/geoip/releases/latest/download/geoip.dat)");
        assert_eq!(
            format_download_error(&err),
            "error sending request: client error (Connect): invalid peer certificate: UnknownIssuer"
        );
        assert_eq!(format_download_error(&anyhow::anyhow!("empty file")), "empty file");
    }

    #[tokio::test]
    async fn test_spawn_auto_updater_triggers_initial_download_when_geo_files_missing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let entries = vec![GeoDomainEntry {
            kind: GeoDomainType::RootDomain,
            value: "initial-fetch.example".to_string(),
            attrs: vec![],
        }];
        let site_bytes = encode_geosite_dat(&[("testtag", &entries)]);
        let nets: Vec<IpNet> = vec!["198.51.100.0/24".parse().unwrap()];
        let ip_bytes = encode_geoip_dat(&[("testip", &nets)]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let site_srv = site_bytes.clone();
        let ip_srv = ip_bytes.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("GET /geosite.dat ") {
                    &site_srv
                } else {
                    &ip_srv
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(hdr.as_bytes()).await.unwrap();
                sock.write_all(body).await.unwrap();
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "soga_geo_init_fetch_{}",
            uuid::Uuid::new_v4()
        ));
        let geosite_path = tmp_dir.join("geosite.dat");
        let geoip_path = tmp_dir.join("geoip.dat");
        assert!(!geosite_path.exists() && !geoip_path.exists());

        let geo_conf = GeoConf {
            geo_update_enable: true,
            geo_update_interval: 72,
            geo_site_url: format!("http://{addr}/geosite.dat"),
            geo_ip_url: format!("http://{addr}/geoip.dat"),
        };

        let store = GeoStore::with_dir(&tmp_dir, geo_conf);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let done_tx = parking_lot::Mutex::new(Some(done_tx));
        store.on_update(Arc::new(move || {
            if let Some(tx) = done_tx.lock().take() {
                let _ = tx.send(());
            }
        }));

        let cancel = CancellationToken::new();
        let handle = store.spawn_auto_updater(cancel.clone());

        tokio::time::timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("initial geo download must complete promptly in background")
            .unwrap();
        server.await.unwrap();

        assert!(geosite_path.exists());
        assert!(geoip_path.exists());
        assert_eq!(store.lookup_geosite("testtag").len(), 1);
        assert!(
            store
                .lookup_geoip("testip")
                .unwrap()
                .contains("198.51.100.42".parse().unwrap())
        );

        cancel.cancel();
        let _ = handle.await;
        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    }
}
