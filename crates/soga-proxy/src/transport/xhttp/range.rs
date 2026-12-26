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

    // 1. Check URL Path segments: `/<base_path>/<session_id>[/<seq>]` with strict `/` boundary
    let rel = match_xhttp_base_path(base_path, path).unwrap_or("");
    if !rel.is_empty() {
        let mut segs = rel.split('/').filter(|s| !s.is_empty());
        if let Some(first) = segs.next() {
            out.session_id = Some(first.to_string());
            if let Some(second) = segs.next()
                && let Ok(parsed_seq) = second.parse::<u64>()
            {
                out.seq = Some(parsed_seq);
            }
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
