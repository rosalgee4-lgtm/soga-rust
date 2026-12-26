use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::{BufMut, BytesMut};
use http::header;
use instant_acme::{AuthorizationStatus, ChallengeType, Order, OrderStatus, RetryPolicy};
use rand::Rng;
use reqwest::Client;
use soga_common::http::default_client;
use tracing::{debug, info, warn};

use crate::cert::dns_provider::{
    DnsProvider, DnsRecordHandle, is_public_suffix, normalize_acme_challenge_fqdn,
    split_fqdn_with_zone, split_root_and_sub,
};
use crate::dns::upstream::MAX_DNS_POINTER_JUMPS;

/// Built-in RFC 8484 binary wire DoH endpoints for DNS-01 authoritative zone discovery and TXT propagation
/// Google (`8.8.8.8`), Cloudflare (`1.1.1.1`), and Alibaba Public DNS (`223.5.5.5`).
pub const DEFAULT_DOH_WIRE_ENDPOINTS: &[&str] = &[
    "https://8.8.8.8/dns-query",
    "https://1.1.1.1/dns-query",
    "https://223.5.5.5/dns-query",
];

pub const DNS_TYPE_NS: u16 = 2;
pub const DNS_TYPE_SOA: u16 = 6;
pub const DNS_TYPE_TXT: u16 = 16;
const DNS_CLASS_IN: u16 = 1;

/// Default DoH TXT propagation polling interval (`10s`, aligned with).
pub const PROPAGATION_POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Default total DoH TXT propagation timeout (`1200s = 20m`, aligned with).
pub const DEFAULT_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(1200);
/// Per-request DoH HTTP timeout (`6s`).
const DOH_REQUEST_TIMEOUT: Duration = Duration::from_secs(6);

/// Encodes a standard RFC 1035 / RFC 8484 DNS wireformat query message for `qtype` and `QCLASS=IN (1)`.
pub fn build_dns_wire_query(fqdn: &str, qtype: u16) -> Result<Vec<u8>> {
    let clean = fqdn.trim().trim_end_matches('.');
    if clean.is_empty() {
        bail!("empty FQDN in DoH wire query");
    }

    let tx_id: u16 = rand::thread_rng().r#gen();
    let mut buf = BytesMut::with_capacity(64 + clean.len());
    buf.put_u16(tx_id);
    buf.put_u16(0x0100); // RD = 1 (Recursion Desired)
    buf.put_u16(1); // QDCOUNT = 1
    buf.put_u16(0); // ANCOUNT = 0
    buf.put_u16(0); // NSCOUNT = 0
    buf.put_u16(0); // ARCOUNT = 0

    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            bail!("invalid DNS label '{label}' in '{fqdn}'");
        }
        buf.put_u8(bytes.len() as u8);
        buf.put_slice(bytes);
    }
    buf.put_u8(0); // Root terminator
    buf.put_u16(qtype);
    buf.put_u16(DNS_CLASS_IN);

    Ok(buf.to_vec())
}

/// Encodes a standard RFC 1035 / RFC 8484 DNS wireformat query message for `QTYPE=TXT (16), QCLASS=IN (1)`.
pub fn build_dns_txt_wire_query(fqdn: &str) -> Result<Vec<u8>> {
    build_dns_wire_query(fqdn, DNS_TYPE_TXT)
}

/// Decodes a (potentially `0xC0`-compressed) DNS wire owner name starting at `start_offset`,
/// returning `(lowercase_fqdn, offset_immediately_after_name_field)`.
pub fn decode_dns_wire_name(msg: &[u8], start_offset: usize) -> Result<(String, usize)> {
    let mut pos = start_offset;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total_bytes = 0usize;

    loop {
        if pos >= msg.len() {
            bail!("truncated DNS name at offset {pos}");
        }
        let len = msg[pos];
        if len == 0 {
            let end = next_offset.unwrap_or(pos + 1);
            return Ok((labels.join("."), end));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= msg.len() {
                bail!("truncated DNS compression pointer at offset {pos}");
            }
            if next_offset.is_none() {
                next_offset = Some(pos + 2);
            }
            let target = (((len & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
            if target >= msg.len() || target == pos {
                bail!("invalid DNS compression pointer target {target} at offset {pos}");
            }
            pos = target;
            jumps += 1;
            if jumps > MAX_DNS_POINTER_JUMPS {
                bail!("DNS compression pointer loop exceeded {MAX_DNS_POINTER_JUMPS} jumps");
            }
            continue;
        }
        if (len & 0xC0) != 0 {
            bail!("invalid DNS label length byte 0x{len:02x}");
        }
        let label_len = len as usize;
        let label_start = pos + 1;
        let label_end = label_start + label_len;
        if label_end > msg.len() {
            bail!("truncated DNS label at offset {pos}");
        }
        total_bytes += label_len + 1;
        if total_bytes > 255 {
            bail!("decoded DNS name exceeds 255 bytes");
        }
        let label_str = std::str::from_utf8(&msg[label_start..label_end])
            .context("non-UTF8 DNS label in wire response")?
            .to_ascii_lowercase();
        labels.push(label_str);
        pos = label_end;
    }
}

/// Parses all `TXT (16)` record strings out of an RFC 1035 / RFC 8484 DNS wireformat response.
/// Concatenates multi-chunk `<character-string>` segments within a single TXT RDATA per RFC 1035 Section 3.3.14.
pub fn parse_dns_txt_wire_response(msg: &[u8]) -> Result<Vec<String>> {
    if msg.len() < 12 {
        bail!("DNS response too short ({} bytes)", msg.len());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = flags & 0x000F;
    if rcode == 3 {
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(anyhow::anyhow!("DoH DNS server returned rcode {rcode}"));
    }
    let qd_count = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an_count = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qd_count {
        let (_, after_qname) = decode_dns_wire_name(msg, pos)?;
        if after_qname + 4 > msg.len() {
            bail!("truncated DNS question section");
        }
        pos = after_qname + 4;
    }

    let mut txt_values = Vec::new();
    for _ in 0..an_count {
        let (_, after_name) = decode_dns_wire_name(msg, pos)?;
        pos = after_name;
        if pos + 10 > msg.len() {
            bail!("truncated DNS RR header");
        }
        let rr_type = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rd_len = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rd_len > msg.len() {
            bail!("truncated DNS RR RDATA");
        }
        if rr_type == DNS_TYPE_TXT {
            let rdata = &msg[pos..pos + rd_len];
            let mut cursor = 0usize;
            let mut combined = Vec::with_capacity(rd_len);
            while cursor < rdata.len() {
                let slen = rdata[cursor] as usize;
                cursor += 1;
                if cursor + slen > rdata.len() {
                    break;
                }
                combined.extend_from_slice(&rdata[cursor..cursor + slen]);
                cursor += slen;
            }
            if let Ok(s) = String::from_utf8(combined) {
                txt_values.push(s);
            }
        }
        pos += rd_len;
    }

    Ok(txt_values)
}

/// Checks whether an RFC 1035 / RFC 8484 DNS wire response contains an Answer-section `SOA (6)` or `NS (2)`
/// record whose owner name matches `candidate_zone` case-insensitively (`..`).
///
/// Requiring `owner_name == candidate_zone` in the Answer section rejects both parent-zone SOA records
/// returned in the Authority (`NSCOUNT`) section for non-apex subdomains and `CNAME`-redirected SOA records.
pub fn response_has_authoritative_zone_rr(msg: &[u8], candidate_zone: &str) -> Result<bool> {
    if msg.len() < 12 {
        bail!("DNS response too short ({} bytes)", msg.len());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = flags & 0x000F;
    if rcode == 3 {
        return Ok(false);
    }
    if rcode != 0 {
        return Err(anyhow::anyhow!("DoH DNS server returned rcode {rcode}"));
    }
    let qd_count = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an_count = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let expected = candidate_zone.trim().trim_end_matches('.');

    let mut pos = 12usize;
    for _ in 0..qd_count {
        let (_, after_qname) = decode_dns_wire_name(msg, pos)?;
        if after_qname + 4 > msg.len() {
            bail!("truncated DNS question section");
        }
        pos = after_qname + 4;
    }

    for _ in 0..an_count {
        let (owner_name, after_name) = decode_dns_wire_name(msg, pos)?;
        pos = after_name;
        if pos + 10 > msg.len() {
            bail!("truncated DNS RR header");
        }
        let rr_type = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rr_class = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let rd_len = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rd_len > msg.len() {
            bail!("truncated DNS RR RDATA");
        }
        if rr_class == DNS_CLASS_IN
            && matches!(rr_type, DNS_TYPE_SOA | DNS_TYPE_NS)
            && owner_name.eq_ignore_ascii_case(expected)
        {
            return Ok(true);
        }
        pos += rd_len;
    }

    Ok(false)
}

/// Sends a raw RFC 8484 binary DNS wire query (`application/dns-message` POST) to `endpoint`.
pub async fn query_doh_wire_raw(
    client: &Client,
    endpoint: &str,
    qname: &str,
    qtype: u16,
) -> Result<bytes::Bytes> {
    let wire_query = build_dns_wire_query(qname, qtype)?;
    let resp = tokio::time::timeout(
        DOH_REQUEST_TIMEOUT,
        client
            .post(endpoint)
            .header(header::CONTENT_TYPE, "application/dns-message")
            .header(header::ACCEPT, "application/dns-message")
            .body(wire_query)
            .send(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("DoH wire query to {endpoint} timed out"))??;

    if !resp.status().is_success() {
        bail!("DoH wire endpoint {endpoint} returned status {}", resp.status());
    }
    Ok(resp.bytes().await?)
}

/// Queries an RFC 8484 Wireformat DoH endpoint (`application/dns-message` POST) for `TXT` records of `fqdn`.
pub async fn query_doh_txt_wire(client: &Client, endpoint: &str, fqdn: &str) -> Result<Vec<String>> {
    let bytes = query_doh_wire_raw(client, endpoint, fqdn, DNS_TYPE_TXT).await?;
    parse_dns_txt_wire_response(&bytes)
}

fn normalize_zone_lookup_domain(domain: &str) -> Result<String> {
    let mut cleaned = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(stripped) = cleaned.strip_prefix("*.") {
        cleaned = stripped.to_owned();
    }
    if let Some(stripped) = cleaned.strip_prefix("_acme-challenge.") {
        cleaned = stripped.to_owned();
    }
    if cleaned.is_empty() || !cleaned.contains('.') {
        bail!("invalid domain '{domain}' for DNS zone discovery");
    }
    idna::domain_to_ascii(&cleaned)
        .map_err(|_| anyhow::anyhow!("IDNA conversion failed for domain '{cleaned}'"))
}

/// Discovers the authoritative DNS zone apex for `domain` by peeling labels left-to-right and querying
/// `SOA (6)` / `NS (2)` over RFC 8484 binary DoH (`..`).
pub async fn discover_dns_zone(domain: &str) -> Result<String> {
    discover_dns_zone_with_endpoints(domain, DEFAULT_DOH_WIRE_ENDPOINTS).await
}

/// Discovers the authoritative DNS zone apex for `domain` against explicit RFC 8484 DoH `wire_endpoints`.
///
/// - Peels labels left-to-right (skipping bare public suffixes such as `co.uk`, `com.cn`), probing `SOA` and `NS`.
/// - When DoH is reachable and confirms no candidate carries an authoritative `SOA`/`NS` zone record, fails
/// - When all DoH endpoints are unreachable at transport level (e.g. completely offline air-gapped test),
///   falls back to static `split_root_and_sub`.
pub async fn discover_dns_zone_with_endpoints(
    domain: &str,
    wire_endpoints: &[&str],
) -> Result<String> {
    let clean_domain = normalize_zone_lookup_domain(domain)?;
    info!("query dns zone of {clean_domain}");

    if wire_endpoints.is_empty() {
        let fqdn = format!("_acme-challenge.{clean_domain}");
        let (fallback_zone, _) = split_root_and_sub(&fqdn)?;
        return Ok(fallback_zone);
    }

    let labels: Vec<&str> = clean_domain.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        bail!("dns zone of {clean_domain} not found");
    }

    let client = default_client();
    let mut any_doh_responded = false;

    for idx in 0..=(labels.len() - 2) {
        let candidate = labels[idx..].join(".");
        if is_public_suffix(&candidate) {
            continue;
        }

        for &qtype in &[DNS_TYPE_SOA, DNS_TYPE_NS] {
            let mut got_definitive_negative = false;
            for &ep in wire_endpoints {
                match query_doh_wire_raw(client, ep, &candidate, qtype).await {
                    Ok(wire_bytes) => {
                        match response_has_authoritative_zone_rr(&wire_bytes, &candidate) {
                            Ok(true) => {
                                debug!(
                                    "discovered authoritative DNS zone '{}' for '{}' via {} (qtype={})",
                                    candidate, clean_domain, ep, qtype
                                );
                                return Ok(candidate);
                            }
                            Ok(false) => {
                                any_doh_responded = true;
                                got_definitive_negative = true;
                                break;
                            }
                            Err(err) => {
                                debug!(
                                    "malformed or non-definitive DoH wire response on {ep} for {candidate} (qtype={qtype}): {err}"
                                );
                            }
                        }
                    }
                    Err(err) => {
                        debug!(
                            "DoH zone query on {ep} for {candidate} (qtype={qtype}) failed: {err}"
                        );
                    }
                }
            }
            let _ = got_definitive_negative;
        }
    }

    if any_doh_responded {
        bail!("dns zone of {clean_domain} not found");
    }

    let fqdn = format!("_acme-challenge.{clean_domain}");
    let (fallback_zone, _) = split_root_and_sub(&fqdn)?;
    warn!(
        "all DoH endpoints unreachable while querying zone of {}; falling back to static zone '{}'",
        clean_domain, fallback_zone
    );
    Ok(fallback_zone)
}

/// Polls RFC 8484 binary DoH resolvers (`8.8.8.8`, `1.1.1.1`, `223.5.5.5`) every `10s` (up to `max_wait`,
/// default `1200s`) until `expected_value` appears in the `TXT` RRset of `fqdn` (`..`).
///
/// Fails strictly with `"dns record {fqdn} did not take effect"` if `max_wait` expires without observing
/// `expected_value`.
pub async fn wait_for_txt_propagation(
    fqdn: &str,
    expected_value: &str,
    wire_endpoints: &[&str],
    max_wait: Duration,
) -> Result<()> {
    wait_for_txt_propagation_with_interval(
        fqdn,
        expected_value,
        wire_endpoints,
        PROPAGATION_POLL_INTERVAL,
        max_wait,
    )
    .await
}

/// Configurable-interval RFC 8484 DoH TXT propagation poller (`..`).
pub async fn wait_for_txt_propagation_with_interval(
    fqdn: &str,
    expected_value: &str,
    wire_endpoints: &[&str],
    poll_interval: Duration,
    max_wait: Duration,
) -> Result<()> {
    if wire_endpoints.is_empty() {
        bail!("dns record {fqdn} did not take effect");
    }

    let client = default_client();
    let deadline = Instant::now() + max_wait;

    loop {
        for &ep in wire_endpoints {
            match query_doh_txt_wire(client, ep, fqdn).await {
                Ok(values) => {
                    if values.iter().any(|v| v == expected_value) {
                        info!("ACME DNS-01 TXT record propagated (RFC 8484) on {ep} for {fqdn}");
                        return Ok(());
                    }
                }
                Err(err) => {
                    debug!("DoH wire TXT check on {ep} for {fqdn} failed: {err}");
                }
            }
        }

        let now = Instant::now();
        if now >= deadline {
            bail!("dns record {fqdn} did not take effect");
        }

        let remaining = deadline.saturating_duration_since(now);
        let sleep_dur = if poll_interval.is_zero() {
            Duration::from_millis(1)
        } else {
            poll_interval.min(remaining)
        };
        tokio::time::sleep(sleep_dur).await;
    }
}

/// Creates `_acme-challenge` TXT records using live DoH authoritative zone discovery and verifies
/// RFC 8484 DoH propagation before returning the created [`DnsRecordHandle`]s.
///
/// On any failure (zone not found, create error, or `"dns record {fqdn} did not take effect"` timeout),
/// cleans up all already-created TXT records before returning `Err`.
pub async fn provision_and_verify_dns01_challenges(
    challenges: &[(String, String)],
    provider: &Arc<dyn DnsProvider>,
    wire_endpoints: &[&str],
    poll_interval: Duration,
    propagation_timeout: Duration,
) -> Result<Vec<DnsRecordHandle>> {
    let mut created_handles: Vec<DnsRecordHandle> = Vec::new();

    let res: Result<()> = async {
        let mut pending_fqdns: Vec<(String, String)> = Vec::with_capacity(challenges.len());
        for (domain, txt_value) in challenges {
            let fqdn = normalize_acme_challenge_fqdn(domain)?;
            let zone = discover_dns_zone_with_endpoints(domain, wire_endpoints).await?;
            let (root_zone, sub_domain) = split_fqdn_with_zone(&fqdn, &zone)?;

            let handle = provider
                .create_txt_in_zone(&fqdn, &root_zone, &sub_domain, txt_value)
                .await?;
            info!("added dns record {fqdn}, waiting for it to take effect");
            created_handles.push(handle);
            pending_fqdns.push((fqdn, txt_value.clone()));
        }

        for (fqdn, txt_value) in &pending_fqdns {
            wait_for_txt_propagation_with_interval(
                fqdn,
                txt_value,
                wire_endpoints,
                poll_interval,
                propagation_timeout,
            )
            .await?;
        }

        Ok(())
    }
    .await;

    if let Err(err) = res {
        cleanup_dns01_records(provider, &created_handles).await;
        return Err(err);
    }

    Ok(created_handles)
}

async fn cleanup_dns01_records(provider: &Arc<dyn DnsProvider>, handles: &[DnsRecordHandle]) {
    for handle in handles.iter().rev() {
        if let Err(err) = provider.delete_txt(handle).await {
            warn!("remove dns record {} failed: {err}", handle.fqdn);
        }
    }
}

/// Completes all pending `DNS-01` authorizations on `order` using `provider`, performs live DoH SOA/NS
/// zone discovery, enforces RFC 8484 DoH TXT propagation verification (`10s` interval, `1200s` timeout)
/// before calling `challenge.set_ready()`, polls `order.poll_ready()`, and guarantees `delete_txt`
/// cleanup of every created `_acme-challenge` TXT record on both success and error paths.
pub async fn fulfill_dns01_order(
    order: &mut Order,
    provider: &Arc<dyn DnsProvider>,
) -> Result<()> {
    // Phase 1: Collect all pending DNS-01 challenges from the ACME order.
    let mut challenges: Vec<(String, String)> = Vec::new();
    {
        let mut auths = order.authorizations();
        while let Some(auth_res) = auths.next().await {
            let mut auth = auth_res.context("failed to fetch ACME authorization")?;
            match auth.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                other => bail!("unexpected ACME authorization status: {other:?}"),
            }

            let domain = auth.identifier().to_string();
            let challenge = auth
                .challenge(ChallengeType::Dns01)
                .ok_or_else(|| anyhow::anyhow!("ACME server did not offer dns-01 challenge for '{domain}'"))?;
            let txt_value = challenge.key_authorization().dns_value();
            challenges.push((domain, txt_value));
        }
    }

    // Phase 2: Discover authoritative zone via DoH SOA/NS, create TXT records, and strictly verify DoH TXT propagation.
    let created_handles = provision_and_verify_dns01_challenges(
        &challenges,
        provider,
        DEFAULT_DOH_WIRE_ENDPOINTS,
        PROPAGATION_POLL_INTERVAL,
        DEFAULT_PROPAGATION_TIMEOUT,
    )
    .await?;

    // Phase 3 & 4: Notify ACME CA (`set_ready`) and poll order until Ready (with guaranteed TXT cleanup).
    let finalize_res: Result<()> = async {
        {
            let mut auths = order.authorizations();
            while let Some(auth_res) = auths.next().await {
                let mut auth = auth_res?;
                if auth.status == AuthorizationStatus::Pending
                    && let Some(mut challenge) = auth.challenge(ChallengeType::Dns01)
                {
                    challenge
                        .set_ready()
                        .await
                        .context("failed to mark ACME dns-01 challenge ready")?;
                }
            }
        }

        let retry = RetryPolicy::new()
            .initial_delay(Duration::from_secs(2))
            .backoff(1.5)
            .timeout(Duration::from_secs(300));
        let status = order
            .poll_ready(&retry)
            .await
            .context("ACME DNS-01 order readiness polling failed")?;
        if status != OrderStatus::Ready {
            bail!("ACME DNS-01 order entered unexpected status {status:?}");
        }

        Ok(())
    }
    .await;

    cleanup_dns01_records(provider, &created_handles).await;
    finalize_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::dns_provider::DnsBoxFuture;
    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn encode_wire_name_uncompressed(buf: &mut BytesMut, name: &str) {
        let clean = name.trim().trim_end_matches('.');
        if !clean.is_empty() {
            for label in clean.split('.') {
                buf.put_u8(label.len() as u8);
                buf.put_slice(label.as_bytes());
            }
        }
        buf.put_u8(0);
    }

    fn parse_wire_question(query: &[u8]) -> (u16, String, u16) {
        let tx_id = u16::from_be_bytes([query[0], query[1]]);
        let (qname, after) = decode_dns_wire_name(query, 12).unwrap();
        let qtype = u16::from_be_bytes([query[after], query[after + 1]]);
        (tx_id, qname, qtype)
    }

    fn build_wire_response_header_and_question(
        query: &[u8],
        rcode: u16,
        an_count: u16,
    ) -> BytesMut {
        let (_, after_qname) = decode_dns_wire_name(query, 12).unwrap();
        let q_end = after_qname + 4;
        let mut resp = BytesMut::with_capacity(256);
        resp.put_slice(&query[..2]); // TxID
        resp.put_u16(0x8180 | (rcode & 0x000F));
        resp.put_u16(1); // QDCOUNT = 1
        resp.put_u16(an_count);
        resp.put_u16(0);
        resp.put_u16(0);
        resp.put_slice(&query[12..q_end]);
        resp
    }

    async fn read_http_post_body(sock: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 512];
        let mut split_at = None;
        let mut expected_total = None;
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if expected_total.is_none()
                && let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let clen = String::from_utf8_lossy(&buf[..p])
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                split_at = Some(p);
                expected_total = Some(p + 4 + clen);
            }
            if let Some(exp) = expected_total
                && buf.len() >= exp
            {
                break;
            }
        }
        let hdr_end = split_at.unwrap_or(buf.len());
        let headers = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
        let body = if hdr_end + 4 <= buf.len() {
            buf[hdr_end + 4..expected_total.unwrap_or(buf.len())].to_vec()
        } else {
            Vec::new()
        };
        (headers, body)
    }

    async fn write_doh_wire_http_response(sock: &mut TcpStream, wire: &[u8]) {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );
        sock.write_all(hdr.as_bytes()).await.unwrap();
        sock.write_all(wire).await.unwrap();
    }

    #[derive(Default)]
    struct MockRecordingProvider {
        created: Mutex<Vec<DnsRecordHandle>>,
        deleted: Mutex<Vec<DnsRecordHandle>>,
    }

    impl DnsProvider for MockRecordingProvider {
        fn name(&self) -> &'static str {
            "mock"
        }

        fn create_txt<'a>(
            &'a self,
            fqdn: &'a str,
            value: &'a str,
        ) -> DnsBoxFuture<'a, Result<DnsRecordHandle>> {
            Box::pin(async move {
                let (zone, sub) = split_root_and_sub(fqdn)?;
                self.create_txt_in_zone(fqdn, &zone, &sub, value).await
            })
        }

        fn create_txt_in_zone<'a>(
            &'a self,
            fqdn: &'a str,
            zone: &'a str,
            sub_domain: &'a str,
            value: &'a str,
        ) -> DnsBoxFuture<'a, Result<DnsRecordHandle>> {
            Box::pin(async move {
                let handle = DnsRecordHandle::new(fqdn, zone, sub_domain, value)
                    .with_record_id("rec-mock-1");
                self.created.lock().push(handle.clone());
                Ok(handle)
            })
        }

        fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.deleted.lock().push(handle.clone());
                Ok(())
            })
        }
    }

    #[test]
    fn test_default_doh_endpoints_and_polling_constants() {
        assert_eq!(
            DEFAULT_DOH_WIRE_ENDPOINTS,
            &[
                "https://8.8.8.8/dns-query",
                "https://1.1.1.1/dns-query",
                "https://223.5.5.5/dns-query",
            ]
        );
        assert_eq!(PROPAGATION_POLL_INTERVAL, Duration::from_secs(10));
        assert_eq!(DEFAULT_PROPAGATION_TIMEOUT, Duration::from_secs(1200));
    }

    #[test]
    fn test_rfc8484_dns_txt_wire_query_and_response_roundtrip() {
        let query = build_dns_txt_wire_query("_acme-challenge.example.com.").unwrap();
        assert!(query.len() > 12);
        let mut resp = build_wire_response_header_and_question(&query, 0, 1);
        // Answer: pointer to offset 12 (0xC00C), TYPE=TXT(16), CLASS=IN(1), TTL=120
        resp.put_u16(0xC00C);
        resp.put_u16(DNS_TYPE_TXT);
        resp.put_u16(DNS_CLASS_IN);
        resp.put_u32(120);
        let txt = b"acme_dns01_key_auth_digest_43_chars_xyz";
        resp.put_u16((1 + txt.len()) as u16);
        resp.put_u8(txt.len() as u8);
        resp.put_slice(txt);

        let parsed = parse_dns_txt_wire_response(&resp).unwrap();
        assert_eq!(parsed, vec!["acme_dns01_key_auth_digest_43_chars_xyz"]);
    }

    #[tokio::test]
    async fn test_discover_dns_zone_delegated_subzone_and_not_found_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let (headers, body) = read_http_post_body(&mut sock).await;
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains("content-type: application/dns-message")
                );
                let (_tx_id, qname, qtype) = parse_wire_question(&body);

                // Simulate delegated subzone `corp.example.com` and non-PSL zone `user.eu.org`
                let is_zone = matches!(
                    (qname.as_str(), qtype),
                    ("corp.example.com", DNS_TYPE_SOA) | ("user.eu.org", DNS_TYPE_NS)
                );
                if is_zone {
                    let mut resp = build_wire_response_header_and_question(&body, 0, 1);
                    encode_wire_name_uncompressed(&mut resp, &qname);
                    resp.put_u16(qtype);
                    resp.put_u16(DNS_CLASS_IN);
                    resp.put_u32(300);
                    // Minimal RDATA (single root byte 0x00)
                    resp.put_u16(1);
                    resp.put_u8(0);
                    write_doh_wire_http_response(&mut sock, &resp).await;
                } else {
                    // NODATA (RCODE=0, ANCOUNT=0)
                    let resp = build_wire_response_header_and_question(&body, 0, 0);
                    write_doh_wire_http_response(&mut sock, &resp).await;
                }
            }
        });

        let ep = format!("http://{addr}/dns-query");
        let endpoints = [ep.as_str()];

        // 1. Delegated subzone `api.dev.corp.example.com` resolves to `corp.example.com` (sub = `_acme-challenge.api.dev`)
        let zone1 = discover_dns_zone_with_endpoints("*.api.dev.corp.example.com", &endpoints)
            .await
            .unwrap();
        assert_eq!(zone1, "corp.example.com");
        let (z1, sub1) =
            split_fqdn_with_zone("_acme-challenge.api.dev.corp.example.com", &zone1).unwrap();
        assert_eq!(z1, "corp.example.com");
        assert_eq!(sub1, "_acme-challenge.api.dev");

        // 2. Non-static multi-label suffix `app.user.eu.org` resolves accurately to `user.eu.org` via NS RR
        let zone2 = discover_dns_zone_with_endpoints("app.user.eu.org", &endpoints)
            .await
            .unwrap();
        assert_eq!(zone2, "user.eu.org");

        // 3. Domain with no authoritative SOA/NS zone anywhere fails strictly with `"dns zone of... not found"`
        let err = discover_dns_zone_with_endpoints("ghost.invalid.test", &endpoints)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "dns zone of ghost.invalid.test not found");

        server.abort();
    }

    #[tokio::test]
    async fn test_discover_dns_zone_falls_back_on_servfail_and_refused_doh_rcodes() {
        let query = build_dns_wire_query("example.com", DNS_TYPE_SOA).unwrap();
        let nxdomain_resp = build_wire_response_header_and_question(&query, 3, 0);
        assert!(!response_has_authoritative_zone_rr(&nxdomain_resp, "example.com").unwrap());

        let servfail_resp = build_wire_response_header_and_question(&query, 2, 0);
        let sf_err = response_has_authoritative_zone_rr(&servfail_resp, "example.com").unwrap_err();
        assert_eq!(sf_err.to_string(), "DoH DNS server returned rcode 2");

        let refused_resp = build_wire_response_header_and_question(&query, 5, 0);
        let ref_err = response_has_authoritative_zone_rr(&refused_resp, "example.com").unwrap_err();
        assert_eq!(ref_err.to_string(), "DoH DNS server returned rcode 5");

        // Endpoint #1 always returns HTTP 200 with SERVFAIL (2);
        // Endpoint #2 always returns HTTP 200 with REFUSED (5);
        // Endpoint #3 returns HTTP 200 with NOERROR (0) + authoritative SOA for `corp.example.com`.
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let s1 = tokio::spawn(async move {
            while let Ok((mut sock, _)) = l1.accept().await {
                let (_, body) = read_http_post_body(&mut sock).await;
                let resp = build_wire_response_header_and_question(&body, 2, 0);
                write_doh_wire_http_response(&mut sock, &resp).await;
            }
        });

        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let s2 = tokio::spawn(async move {
            while let Ok((mut sock, _)) = l2.accept().await {
                let (_, body) = read_http_post_body(&mut sock).await;
                let resp = build_wire_response_header_and_question(&body, 5, 0);
                write_doh_wire_http_response(&mut sock, &resp).await;
            }
        });

        let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a3 = l3.local_addr().unwrap();
        let s3 = tokio::spawn(async move {
            while let Ok((mut sock, _)) = l3.accept().await {
                let (_, body) = read_http_post_body(&mut sock).await;
                let (_, qname, qtype) = parse_wire_question(&body);
                if qname == "corp.example.com" && qtype == DNS_TYPE_SOA {
                    let mut resp = build_wire_response_header_and_question(&body, 0, 1);
                    encode_wire_name_uncompressed(&mut resp, &qname);
                    resp.put_u16(DNS_TYPE_SOA);
                    resp.put_u16(DNS_CLASS_IN);
                    resp.put_u32(300);
                    resp.put_u16(1);
                    resp.put_u8(0);
                    write_doh_wire_http_response(&mut sock, &resp).await;
                } else {
                    // Definitive NXDOMAIN (rcode = 3) for non-zone subdomains
                    let resp = build_wire_response_header_and_question(&body, 3, 0);
                    write_doh_wire_http_response(&mut sock, &resp).await;
                }
            }
        });

        let ep1 = format!("http://{a1}/dns-query");
        let ep2 = format!("http://{a2}/dns-query");
        let ep3 = format!("http://{a3}/dns-query");
        let endpoints = [ep1.as_str(), ep2.as_str(), ep3.as_str()];

        let zone = discover_dns_zone_with_endpoints("sub.corp.example.com", &endpoints)
            .await
            .unwrap();
        assert_eq!(zone, "corp.example.com");

        s1.abort();
        s2.abort();
        s3.abort();
    }

    #[tokio::test]
    async fn test_dns01_wire_propagation_success_and_strict_timeout_cleanup() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let (_headers, body) = read_http_post_body(&mut sock).await;
                let (_tx_id, qname, qtype) = parse_wire_question(&body);

                if qname == "example.com" && qtype == DNS_TYPE_SOA {
                    let mut resp = build_wire_response_header_and_question(&body, 0, 1);
                    resp.put_u16(0xC00C);
                    resp.put_u16(DNS_TYPE_SOA);
                    resp.put_u16(DNS_CLASS_IN);
                    resp.put_u32(300);
                    resp.put_u16(1);
                    resp.put_u8(0);
                    write_doh_wire_http_response(&mut sock, &resp).await;
                } else if qname == "_acme-challenge.ok.example.com" && qtype == DNS_TYPE_TXT {
                    let mut resp = build_wire_response_header_and_question(&body, 0, 1);
                    resp.put_u16(0xC00C);
                    resp.put_u16(DNS_TYPE_TXT);
                    resp.put_u16(DNS_CLASS_IN);
                    resp.put_u32(60);
                    let val = b"valid-txt-token-123";
                    resp.put_u16((1 + val.len()) as u16);
                    resp.put_u8(val.len() as u8);
                    resp.put_slice(val);
                    write_doh_wire_http_response(&mut sock, &resp).await;
                } else {
                    // Stale/empty TXT response for `_acme-challenge.stale.example.com`
                    let resp = build_wire_response_header_and_question(&body, 0, 0);
                    write_doh_wire_http_response(&mut sock, &resp).await;
                }
            }
        });

        let ep = format!("http://{addr}/dns-query");
        let endpoints = [ep.as_str()];

        // Case A: Propagated TXT record succeeds and passes DoH-discovered zone + sub_domain to provider
        let mock_ok = Arc::new(MockRecordingProvider::default());
        let dyn_ok: Arc<dyn DnsProvider> = mock_ok.clone();
        let handles = provision_and_verify_dns01_challenges(
            &[("ok.example.com".to_owned(), "valid-txt-token-123".to_owned())],
            &dyn_ok,
            &endpoints,
            Duration::from_millis(10),
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        assert_eq!(handles.len(), 1);
        assert_eq!(handles[0].root_domain, "example.com");
        assert_eq!(handles[0].sub_domain, "_acme-challenge.ok");

        // Case B: Unpropagated TXT record MUST NOT succeed silently — must clean up TXT and fail strictly!
        let mock_fail = Arc::new(MockRecordingProvider::default());
        let dyn_fail: Arc<dyn DnsProvider> = mock_fail.clone();
        let err = provision_and_verify_dns01_challenges(
            &[(
                "stale.example.com".to_owned(),
                "expected-token-never-seen".to_owned(),
            )],
            &dyn_fail,
            &endpoints,
            Duration::from_millis(10),
            Duration::from_millis(45),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "dns record _acme-challenge.stale.example.com did not take effect"
        );
        // Verify TXT record was created AND deterministically deleted during failure cleanup!
        assert_eq!(mock_fail.created.lock().len(), 1);
        assert_eq!(mock_fail.deleted.lock().len(), 1);
        assert_eq!(
            mock_fail.deleted.lock()[0].fqdn,
            "_acme-challenge.stale.example.com"
        );

        server.abort();
    }
}
