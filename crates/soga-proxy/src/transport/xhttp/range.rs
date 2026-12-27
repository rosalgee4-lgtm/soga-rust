use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use rand::Rng;

use crate::{RangeParam, XhttpExtra};

const ALPHANUMERIC_CHARS: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Default `xPaddingBytes` range (`100..=1000`).
pub const DEFAULT_X_PADDING_RANGE: RangeParam = RangeParam {
    min: 100,
    max: 1000,
};

/// Default `scMaxEachPostBytes` (`1,000,000` bytes).
pub const DEFAULT_MAX_EACH_POST_BYTES: u64 = 1_000_000;

/// Default `scMaxBufferedPosts` (`30` packets).
pub const DEFAULT_MAX_BUFFERED_POSTS: usize = 30;

/// Default `scStreamUpServerSecs` keepalive interval range (`20..=80` seconds).
pub const DEFAULT_SC_STREAM_UP_SERVER_SECS: RangeParam = RangeParam {
    min: 20,
    max: 80,
};

/// Default per-request raw chunk size when `uplink_data_placement` is `"header"` (`4 KiB`).
pub const DEFAULT_HEADER_UPLINK_CHUNK_SIZE: i64 = 4096;

/// Default per-request raw chunk size when `uplink_data_placement` is `"cookie"` (`2 KiB`).
pub const DEFAULT_COOKIE_UPLINK_CHUNK_SIZE: i64 = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkDataPlacement {
    Body,
    Header,
    Cookie,
}

impl UplinkDataPlacement {
    pub fn from_extra(extra: &XhttpExtra) -> Self {
        match extra.uplink_data_placement.trim().to_ascii_lowercase().as_str() {
            "header" => Self::Header,
            "cookie" => Self::Cookie,
            _ => Self::Body,
        }
    }
}

/// Encodes a raw uplink data slice as unpadded Base64URL for HTTP Header or Cookie transport.
#[inline]
pub fn encode_xhttp_uplink_chunk(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

/// Decodes an unpadded/padded Base64URL or standard Base64 uplink chunk from a Header or Cookie.
pub fn decode_xhttp_uplink_chunk(encoded: &str) -> std::result::Result<Vec<u8>, &'static str> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| "invalid base64 in XHTTP uplink header/cookie")
}

/// Encodes `payload` into `headers` according to `extra.uplink_data_placement` (`"header"` or `"cookie"`),
/// splitting the unpadded Base64URL string across indexed keys (`X-Data-0`, `X-Data-1`, ... for headers;
/// `x_data_0`, `x_data_1`, ... for cookies) according to `extra.uplink_chunk_size`, and returning `true`
/// when header/cookie placement is active (so the HTTP body remains empty).
pub fn apply_xhttp_uplink_data_to_headers(
    payload: &[u8],
    extra: &XhttpExtra,
    headers: &mut HeaderMap,
) -> bool {
    match UplinkDataPlacement::from_extra(extra) {
        UplinkDataPlacement::Body => false,
        UplinkDataPlacement::Header => {
            if !payload.is_empty() {
                let b64 = encode_xhttp_uplink_chunk(payload);
                let raw_key = extra.uplink_data_key.trim();
                let base_key = if raw_key.is_empty() { "X-Data" } else { raw_key };
                let seg_len = extra
                    .uplink_chunk_size
                    .filter(|r| r.max > 0)
                    .map(|r| r.sample().max(1) as usize)
                    .unwrap_or(DEFAULT_HEADER_UPLINK_CHUNK_SIZE as usize)
                    .max(1);
                for (idx, chunk_bytes) in b64.as_bytes().chunks(seg_len).enumerate() {
                    let seg_str = std::str::from_utf8(chunk_bytes).unwrap_or("");
                    let indexed_name = format!("{base_key}-{idx}");
                    let hname = HeaderName::from_bytes(indexed_name.as_bytes())
                        .unwrap_or_else(|_| {
                            HeaderName::from_bytes(format!("x-data-{idx}").as_bytes())
                                .unwrap_or_else(|_| HeaderName::from_static("x-data-0"))
                        });
                    if let Ok(hv) = HeaderValue::from_str(seg_str) {
                        headers.insert(hname, hv);
                    }
                }
            }
            true
        }
        UplinkDataPlacement::Cookie => {
            if !payload.is_empty() {
                let b64 = encode_xhttp_uplink_chunk(payload);
                let raw_key = extra.uplink_data_key.trim();
                let base_key = if raw_key.is_empty() { "x_data" } else { raw_key };
                let seg_len = extra
                    .uplink_chunk_size
                    .filter(|r| r.max > 0)
                    .map(|r| r.sample().max(1) as usize)
                    .unwrap_or(DEFAULT_COOKIE_UPLINK_CHUNK_SIZE as usize)
                    .max(1);
                let mut cookie_segs = Vec::new();
                if let Some(existing) = headers
                    .get(http::header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| !s.trim().is_empty())
                {
                    cookie_segs.push(existing.to_owned());
                }
                for (idx, chunk_bytes) in b64.as_bytes().chunks(seg_len).enumerate() {
                    let seg_str = std::str::from_utf8(chunk_bytes).unwrap_or("");
                    cookie_segs.push(format!("{base_key}_{idx}={seg_str}"));
                }
                if let Ok(hv) = HeaderValue::from_str(&cookie_segs.join("; ")) {
                    headers.insert(http::header::COOKIE, hv);
                }
            }
            true
        }
    }
}

/// Extracts and Base64-decodes uplink bytes from request Headers or `Cookie` when
/// `extra.uplink_data_placement` is `"header"` or `"cookie"`.
/// Supports Xray indexed multi-part keys (`X-Data-0`, `X-Data-1`, ... / `x_data_0`, `x_data_1`, ...)
/// concatenated in numerical order before Base64 decoding, with seamless fallback to unindexed single keys.
/// Returns `Ok(None)` when standard HTTP body uplink placement is used.
pub fn extract_xhttp_uplink_data(
    headers: &HeaderMap,
    extra: &XhttpExtra,
) -> std::result::Result<Option<Bytes>, &'static str> {
    match UplinkDataPlacement::from_extra(extra) {
        UplinkDataPlacement::Body => Ok(None),
        UplinkDataPlacement::Header => {
            let raw_key = extra.uplink_data_key.trim();
            let prefix_a = if raw_key.is_empty() {
                "x-data".to_string()
            } else {
                raw_key.to_ascii_lowercase()
            };
            let prefix_b = if raw_key.is_empty() {
                Some("x_data")
            } else {
                None
            };

            let mut indexed: Vec<(usize, &str)> = Vec::new();
            let mut unindexed: Vec<&str> = Vec::new();

            for (hname, hval) in headers.iter() {
                let lower = hname.as_str().to_ascii_lowercase();
                let suffix_idx = lower
                    .strip_prefix(&prefix_a)
                    .or_else(|| prefix_b.and_then(|pb| lower.strip_prefix(pb)))
                    .and_then(|rest| {
                        rest.strip_prefix('-')
                            .or_else(|| rest.strip_prefix('_'))
                            .and_then(|num| num.parse::<usize>().ok())
                    });
                if let Some(idx) = suffix_idx {
                    let val_str = hval
                        .to_str()
                        .map_err(|_| "non-ASCII XHTTP uplink data header")?;
                    indexed.push((idx, val_str.trim()));
                } else if lower == prefix_a || prefix_b == Some(lower.as_str()) {
                    let val_str = hval
                        .to_str()
                        .map_err(|_| "non-ASCII XHTTP uplink data header")?;
                    unindexed.push(val_str.trim());
                }
            }

            if !indexed.is_empty() {
                indexed.sort_by_key(|&(idx, _)| idx);
                let mut joined = String::new();
                for (expected, (got_idx, part)) in indexed.into_iter().enumerate() {
                    if got_idx != expected {
                        return Err("missing indexed XHTTP uplink header segment");
                    }
                    joined.push_str(part);
                }
                let decoded = decode_xhttp_uplink_chunk(&joined)?;
                return Ok(Some(Bytes::from(decoded)));
            }

            let mut decoded = Vec::new();
            for val_str in unindexed {
                for token in val_str.split(',') {
                    let t = token.trim();
                    if !t.is_empty() {
                        decoded.extend_from_slice(&decode_xhttp_uplink_chunk(t)?);
                    }
                }
            }
            Ok(Some(Bytes::from(decoded)))
        }
        UplinkDataPlacement::Cookie => {
            let raw_key = extra.uplink_data_key.trim();
            let prefix_a = if raw_key.is_empty() {
                "x_data".to_string()
            } else {
                raw_key.to_ascii_lowercase()
            };
            let prefix_b = if raw_key.is_empty() {
                Some("x-data")
            } else {
                None
            };

            let mut indexed: Vec<(usize, &str)> = Vec::new();
            let mut unindexed: Vec<&str> = Vec::new();

            for hval in headers.get_all(http::header::COOKIE) {
                let val_str = hval
                    .to_str()
                    .map_err(|_| "non-ASCII XHTTP Cookie header")?;
                for pair in val_str.split(';') {
                    if let Some((ck, cv)) = pair.trim().split_once('=') {
                        let ck_lower = ck.trim().to_ascii_lowercase();
                        let cv = cv.trim();
                        let suffix_idx = ck_lower
                            .strip_prefix(&prefix_a)
                            .or_else(|| prefix_b.and_then(|pb| ck_lower.strip_prefix(pb)))
                            .and_then(|rest| {
                                rest.strip_prefix('_')
                                    .or_else(|| rest.strip_prefix('-'))
                                    .and_then(|num| num.parse::<usize>().ok())
                            });
                        if let Some(idx) = suffix_idx {
                            indexed.push((idx, cv));
                        } else if ck_lower == prefix_a || prefix_b == Some(ck_lower.as_str()) {
                            unindexed.push(cv);
                        }
                    }
                }
            }

            if !indexed.is_empty() {
                indexed.sort_by_key(|&(idx, _)| idx);
                let mut joined = String::new();
                for (expected, (got_idx, part)) in indexed.into_iter().enumerate() {
                    if got_idx != expected {
                        return Err("missing indexed XHTTP uplink cookie segment");
                    }
                    joined.push_str(part);
                }
                let decoded = decode_xhttp_uplink_chunk(&joined)?;
                return Ok(Some(Bytes::from(decoded)));
            }

            let mut decoded = Vec::new();
            for cv in unindexed {
                if !cv.is_empty() {
                    decoded.extend_from_slice(&decode_xhttp_uplink_chunk(cv)?);
                }
            }
            Ok(Some(Bytes::from(decoded)))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataPlacement {
    Path,
    Query,
    Header,
    Cookie,
}

impl MetadataPlacement {
    pub fn from_config_str(s: &str, default: Self) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "path" => Self::Path,
            "query" => Self::Query,
            "header" => Self::Header,
            "cookie" => Self::Cookie,
            _ => default,
        }
    }
}

/// Extracted XHTTP per-request routing metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedXhttpRequestMeta {
    pub session_id: Option<String>,
    pub seq: Option<u64>,
    pub padding_len: usize,
}

/// Samples a random `X-Padding` string according to `extra.x_padding_bytes` and `extra.x_padding_obfs_mode`.
pub fn generate_x_padding(extra: &XhttpExtra) -> String {
    let range = extra.x_padding_bytes.unwrap_or(DEFAULT_X_PADDING_RANGE);
    let len = range.sample() as usize;
    if len == 0 {
        return String::new();
    }
    if extra.x_padding_obfs_mode {
        let mut rng = rand::thread_rng();
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = rng.gen_range(0..ALPHANUMERIC_CHARS.len());
            out.push(ALPHANUMERIC_CHARS[idx] as char);
        }
        out
    } else {
        "X".repeat(len)
    }
}

/// Strips optional `:port` (and `[]` IPv6 brackets) from an HTTP `Host` / `:authority` value.
pub fn strip_xhttp_host_port(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &rest[..end];
    }
    match trimmed.find(':') {
        Some(pos) if trimmed[pos + 1..].find(':').is_none() => &trimmed[..pos],
        _ => trimmed,
    }
}

/// Validates an incoming request's `Host` / `:authority` against `expected_host` (case-insensitive, ignoring `:port`).
pub fn validate_xhttp_host(expected_host: &str, req_host: Option<&str>) -> bool {
    let exp = strip_xhttp_host_port(expected_host);
    if exp.is_empty() {
        return true;
    }
    let Some(got_raw) = req_host else {
        return false;
    };
    let got = strip_xhttp_host_port(got_raw);
    !got.is_empty() && got.eq_ignore_ascii_case(exp)
}

/// Extracts the normalized URL path portion (excluding scheme, authority, and `?query`) from a raw URI.
pub fn extract_xhttp_uri_path(raw_uri: &str) -> &str {
    let without_query = raw_uri.split('?').next().unwrap_or(raw_uri);
    if let Some(rest) = without_query
        .strip_prefix("http://")
        .or_else(|| without_query.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        without_query
    }
}

/// Matches `req_path` against `base_path` on an exact or `/` segment boundary,
/// returning `Some(relative_tail)` on match or `None` on path mismatch.
pub fn match_xhttp_base_path<'a>(base_path: &str, req_path: &'a str) -> Option<&'a str> {
    if !req_path.starts_with('/') {
        return None;
    }
    let trimmed_base = base_path.trim().split('?').next().unwrap_or("");
    let norm_base = trimmed_base.trim_matches('/');
    if norm_base.is_empty() {
        return Some(req_path.trim_start_matches('/'));
    }
    let after_slash = req_path.strip_prefix('/')?;
    let rest = after_slash.strip_prefix(norm_base)?;
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('/').map(|s| s.trim_start_matches('/'))
    }
}

/// Extracts `(session_id, seq, padding_len)` across URL Path, Query parameters, HTTP Headers, and Cookies.
pub fn extract_xhttp_request_meta(
    base_path: &str,
    raw_uri: &str,
    headers: &HeaderMap,
    extra: &XhttpExtra,
) -> ParsedXhttpRequestMeta {
    let mut out = ParsedXhttpRequestMeta::default();
    let (_, query) = raw_uri.split_once('?').unwrap_or((raw_uri, ""));
    let path = extract_xhttp_uri_path(raw_uri);

    let sess_key = if extra.session_key.is_empty() {
        "x_session"
    } else {
        extra.session_key.as_str()
    };
    let seq_key = if extra.seq_key.is_empty() {
        "x_seq"
    } else {
        extra.seq_key.as_str()
    };
    let pad_key = if extra.x_padding_key.is_empty() {
        "x_padding"
    } else {
        extra.x_padding_key.as_str()
    };
    let pad_hdr_name = if extra.x_padding_header.is_empty() {
        "x-padding"
    } else {
        extra.x_padding_header.as_str()
    };

    let sess_place =
        MetadataPlacement::from_config_str(&extra.session_placement, MetadataPlacement::Path);
    let seq_place =
        MetadataPlacement::from_config_str(&extra.seq_placement, MetadataPlacement::Path);

    // 1. Check URL Path segments according to configured `session_placement` & `seq_placement`
    let rel = match_xhttp_base_path(base_path, path).unwrap_or("");
    if !rel.is_empty() {
        let mut segs = rel.split('/').filter(|s| !s.is_empty());
        if sess_place == MetadataPlacement::Path {
            if let Some(first) = segs.next() {
                out.session_id = Some(first.to_string());
                if seq_place == MetadataPlacement::Path
                    && let Some(second) = segs.next()
                    && let Ok(parsed_seq) = second.parse::<u64>()
                {
                    out.seq = Some(parsed_seq);
                }
            }
        } else if seq_place == MetadataPlacement::Path
            && let Some(first) = segs.next()
            && let Ok(parsed_seq) = first.parse::<u64>()
        {
            out.seq = Some(parsed_seq);
        }
    }

    // 2. Check Query parameters
    if !query.is_empty() {
        for (k, v) in form_urlencoded::parse(query.as_bytes()) {
            if k.eq_ignore_ascii_case(sess_key) && out.session_id.is_none() && !v.is_empty() {
                out.session_id = Some(v.into_owned());
            } else if k.eq_ignore_ascii_case(seq_key)
                && out.seq.is_none()
                && let Ok(s) = v.parse::<u64>()
            {
                out.seq = Some(s);
            } else if k.eq_ignore_ascii_case(pad_key) {
                out.padding_len = v.len();
            }
        }
    }

    // 3. Check HTTP Headers (`X-Session`, `X-Seq`, `X-Padding`, `Referer`)
    let sess_hdr = if extra.session_key.is_empty() {
        "x-session"
    } else {
        extra.session_key.as_str()
    };
    let seq_hdr = if extra.seq_key.is_empty() {
        "x-seq"
    } else {
        extra.seq_key.as_str()
    };

    for (hname, hval) in headers.iter() {
        let name = hname.as_str();
        let Ok(val_str) = hval.to_str() else {
            continue;
        };
        if (name.eq_ignore_ascii_case(sess_hdr) || name.eq_ignore_ascii_case("x-session"))
            && out.session_id.is_none()
            && !val_str.trim().is_empty()
        {
            out.session_id = Some(val_str.trim().to_string());
        } else if (name.eq_ignore_ascii_case(seq_hdr) || name.eq_ignore_ascii_case("x-seq"))
            && out.seq.is_none()
            && let Ok(s) = val_str.trim().parse::<u64>()
        {
            out.seq = Some(s);
        } else if name.eq_ignore_ascii_case(pad_hdr_name) {
            out.padding_len = val_str.len();
        } else if name.eq_ignore_ascii_case("referer")
            && out.padding_len == 0
            && let Some((_, ref_q)) = val_str.split_once('?')
        {
            for (rk, rv) in form_urlencoded::parse(ref_q.as_bytes()) {
                if rk.eq_ignore_ascii_case(pad_key) {
                    out.padding_len = rv.len();
                }
            }
        } else if name.eq_ignore_ascii_case("cookie") {
            for pair in val_str.split(';') {
                if let Some((ck, cv)) = pair.trim().split_once('=') {
                    let ck = ck.trim();
                    let cv = cv.trim();
                    if ck.eq_ignore_ascii_case(sess_key)
                        && out.session_id.is_none()
                        && !cv.is_empty()
                    {
                        out.session_id = Some(cv.to_string());
                    } else if ck.eq_ignore_ascii_case(seq_key)
                        && out.seq.is_none()
                        && let Ok(s) = cv.parse::<u64>()
                    {
                        out.seq = Some(s);
                    } else if ck.eq_ignore_ascii_case(pad_key) && out.padding_len == 0 {
                        out.padding_len = cv.len();
                    }
                }
            }
        }
    }

    out
}

/// Injects `session_id`, `seq`, and random `X-Padding` into an outgoing XHTTP URI and `HeaderMap`.
/// Returns the constructed URI path+query string.
pub fn apply_xhttp_request_meta(
    base_path: &str,
    host: &str,
    session_id: Option<&str>,
    seq: Option<u64>,
    extra: &XhttpExtra,
    headers: &mut HeaderMap,
) -> String {
    let sess_place =
        MetadataPlacement::from_config_str(&extra.session_placement, MetadataPlacement::Path);
    let seq_place =
        MetadataPlacement::from_config_str(&extra.seq_placement, MetadataPlacement::Path);
    let pad_place = extra.x_padding_placement.trim().to_ascii_lowercase();

    let sess_key = if extra.session_key.is_empty() {
        "x_session"
    } else {
        extra.session_key.as_str()
    };
    let seq_key = if extra.seq_key.is_empty() {
        "x_seq"
    } else {
        extra.seq_key.as_str()
    };
    let pad_key = if extra.x_padding_key.is_empty() {
        "x_padding"
    } else {
        extra.x_padding_key.as_str()
    };

    let mut path = if base_path.is_empty() {
        "/".to_string()
    } else if base_path.starts_with('/') {
        base_path.to_string()
    } else {
        format!("/{base_path}")
    };

    let mut query_pairs: Vec<(String, String)> = Vec::new();
    let mut cookie_parts: Vec<String> = Vec::new();

    if let Some(sid) = session_id {
        match sess_place {
            MetadataPlacement::Path => {
                if !path.ends_with('/') {
                    path.push('/');
                }
                path.push_str(sid);
            }
            MetadataPlacement::Query => query_pairs.push((sess_key.to_string(), sid.to_string())),
            MetadataPlacement::Header => {
                let hname = HeaderName::from_bytes(
                    if extra.session_key.is_empty() {
                        b"x-session"
                    } else {
                        extra.session_key.as_bytes()
                    },
                )
                .unwrap_or_else(|_| HeaderName::from_static("x-session"));
                if let Ok(hv) = HeaderValue::from_str(sid) {
                    headers.insert(hname, hv);
                }
            }
            MetadataPlacement::Cookie => cookie_parts.push(format!("{sess_key}={sid}")),
        }
    }

    if let Some(s) = seq {
        let s_str = s.to_string();
        match seq_place {
            MetadataPlacement::Path => {
                if !path.ends_with('/') {
                    path.push('/');
                }
                path.push_str(&s_str);
            }
            MetadataPlacement::Query => query_pairs.push((seq_key.to_string(), s_str)),
            MetadataPlacement::Header => {
                let hname = HeaderName::from_bytes(
                    if extra.seq_key.is_empty() {
                        b"x-seq"
                    } else {
                        extra.seq_key.as_bytes()
                    },
                )
                .unwrap_or_else(|_| HeaderName::from_static("x-seq"));
                if let Ok(hv) = HeaderValue::from_str(&s_str) {
                    headers.insert(hname, hv);
                }
            }
            MetadataPlacement::Cookie => cookie_parts.push(format!("{seq_key}={s_str}")),
        }
    }

    let padding = generate_x_padding(extra);
    if !padding.is_empty() {
        match pad_place.as_str() {
            "query" => query_pairs.push((pad_key.to_string(), padding)),
            "cookie" => cookie_parts.push(format!("{pad_key}={padding}")),
            "header" => {
                let hname = HeaderName::from_bytes(
                    if extra.x_padding_header.is_empty() {
                        b"x-padding"
                    } else {
                        extra.x_padding_header.as_bytes()
                    },
                )
                .unwrap_or_else(|_| HeaderName::from_static("x-padding"));
                if let Ok(hv) = HeaderValue::from_str(&padding) {
                    headers.insert(hname, hv);
                }
            }
            // Default Xray behavior: `queryInHeader` -> `Referer: https://<host><path>?x_padding=XXX...`
            _ => {
                let referer = format!("https://{host}{path}?{pad_key}={padding}");
                if let Ok(hv) = HeaderValue::from_str(&referer) {
                    headers.insert(http::header::REFERER, hv);
                }
            }
        }
    }

    for (hk, hv) in &extra.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(hk.as_bytes()),
            HeaderValue::from_str(hv),
        ) {
            headers.insert(name, val);
        }
    }

    if !cookie_parts.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&cookie_parts.join("; "))
    {
        headers.insert(http::header::COOKIE, hv);
    }

    if query_pairs.is_empty() {
        path
    } else {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in query_pairs {
            ser.append_pair(&k, &v);
        }
        format!("{path}?{}", ser.finish())
    }
}

/// Populates SSE (`text/event-stream`) + `Cache-Control` + `X-Padding` downlink response headers.
pub fn apply_xhttp_downlink_headers(extra: &XhttpExtra, headers: &mut HeaderMap) {
    if !extra.no_sse_header {
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
    } else {
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    headers.insert(
        "access-control-allow-origin",
        HeaderValue::from_static("*"),
    );

    let pad = generate_x_padding(extra);
    if !pad.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&pad)
    {
        headers.insert("x-padding", hv);
    }
}
