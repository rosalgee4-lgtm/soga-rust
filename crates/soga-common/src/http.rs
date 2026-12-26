use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderMap, HeaderValue, header};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ERROR_BODY_MAX_CHARS: usize = 512;

pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.45 Safari/537.36";

static DEFAULT_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static DEFAULT_REQWEST_RESOLVER: OnceLock<Arc<dyn reqwest::dns::Resolve>> = OnceLock::new();
static DEFAULT_HOST_RESOLVER: OnceLock<FallbackHostResolveFn> = OnceLock::new();

/// Async host-resolution fallback hook backed by `soga_core::dns::default::DEFAULT_DNS_RESOLVER`.
pub type FallbackHostResolveFn = std::sync::Arc<
    dyn Fn(
            String,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<Vec<std::net::IpAddr>>> + Send>,
        > + Send
        + Sync,
>;

/// Registers the process-wide fallback DNS resolvers used by [`build_raw_client`] (HTTP/HTTPS)
/// and [`resolve_host_with_fallback`] (MySQL `db_host` fallback).
pub fn install_default_dns_resolver(
    reqwest_resolver: std::sync::Arc<dyn reqwest::dns::Resolve>,
    host_resolver: FallbackHostResolveFn,
) {
    let _ = DEFAULT_REQWEST_RESOLVER.set(reqwest_resolver);
    let _ = DEFAULT_HOST_RESOLVER.set(host_resolver);
}

/// Resolves `host` via the OS resolver (`tokio::net::lookup_host`) first (short-circuiting literal
/// IPv4/IPv6 addresses), falling back to the registered [`FallbackHostResolveFn`] on failure.
pub async fn resolve_host_with_fallback(host: &str) -> anyhow::Result<Vec<std::net::IpAddr>> {
    let trimmed = host.trim();
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim();
    if clean.is_empty() {
        anyhow::bail!("empty target hostname");
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }

    let sys_err = match tokio::net::lookup_host((clean, 0)).await {
        Ok(addrs) => {
            let mut ips = Vec::new();
            for sa in addrs {
                let ip = sa.ip();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            if !ips.is_empty() {
                return Ok(ips);
            }
            anyhow::anyhow!("system lookup returned no addresses for '{clean}'")
        }
        Err(err) => anyhow::Error::new(err),
    };

    if let Some(fallback) = DEFAULT_HOST_RESOLVER.get() {
        let _ = &fallback as &Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<IpAddr>>> + Send>> + Send + Sync>;
        let ips = fallback(clean.to_owned()).await?;
        if !ips.is_empty() {
            return Ok(ips);
        }
    }

    Err(sys_err)
}

#[allow(deprecated)]
fn ensure_rustls_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

/// Builds a shared `reqwest::Client` configured with soga v3.1.0 timeouts
/// default headers (`User-Agent` from, `Cache-Control: no-cache` from),
/// default gzip and environment proxy handling, and rustls ring TLS backend,
/// returning the raw `reqwest::Error` (whose `Display` prints `"builder error"` when CA certs are absent).
pub fn build_raw_client(insecure: bool) -> Result<reqwest::Client, reqwest::Error> {
    ensure_rustls_crypto_provider();

    let mut default_headers = HeaderMap::with_capacity(2);
    default_headers.insert(header::USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
    default_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));

    let mut builder = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .default_headers(default_headers)
        .danger_accept_invalid_certs(insecure);
    if let Some(resolver) = DEFAULT_REQWEST_RESOLVER.get() {
        builder = builder.dns_resolver(Arc::clone(resolver));
    }
    builder.build()
}

/// Builds a shared `reqwest::Client` wrapped in `anyhow::Result`.
pub fn build_client(insecure: bool) -> anyhow::Result<reqwest::Client> {
    build_raw_client(insecure).context("failed to build HTTP client")
}

/// Non-panicking accessor for the process-wide default HTTP client.
/// Caches into `DEFAULT_CLIENT` only on success so transient missing-CA states do not poison the singleton.
pub fn try_default_client() -> Result<reqwest::Client, reqwest::Error> {
    if let Some(client) = DEFAULT_CLIENT.get() {
        return Ok(client.clone());
    }
    let client = build_raw_client(false)?;
    let _ = DEFAULT_CLIENT.set(client.clone());
    Ok(client)
}

/// Returns the process-wide default HTTP client (strict TLS verification).
pub fn default_client() -> &'static reqwest::Client {
    DEFAULT_CLIENT
        .get_or_init(|| build_client(false).expect("failed to initialize default HTTP client"))
}

fn truncate_error_body(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .take(ERROR_BODY_MAX_CHARS)
        .collect()
}

/// Sends an HTTP request and enforces a `2xx` (`200..300`) or `304 Not Modified` status.
///
/// For any other status code, reads the response body, lossily decodes UTF-8,
/// truncates to at most 512 Unicode scalar values, and returns an error formatted as
/// `"status {code} {canonical_reason}: {snippet}"`.
pub async fn send_checked(req: reqwest::RequestBuilder) -> anyhow::Result<reqwest::Response> {
    let resp = req.send().await?;
    let status = resp.status();
    let code = status.as_u16();
    if (200..300).contains(&code) || code == 304 {
        return Ok(resp);
    }

    let body_bytes = resp.bytes().await.unwrap_or_default();
    let snippet = truncate_error_body(&body_bytes);
    let reason = status.canonical_reason().unwrap_or("<unknown status code>");
    anyhow::bail!("status {} {}: {}", code, reason, snippet);
}

/// Cached ETag value and response payload for conditional HTTP GET polling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedEtagEntry {
    pub etag: String,
    pub body: Arc<[u8]>,
}

/// Thread-safe URL -> `(ETag, Arc<[u8]>)` cache shared across node and service pollers.
#[derive(Clone, Debug, Default)]
pub struct EtagCache {
    entries: Arc<DashMap<String, CachedEtagEntry>>,
}

impl EtagCache {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
        }
    }

    pub fn get(&self, url: &str) -> Option<CachedEtagEntry> {
        self.entries.get(url).map(|entry| entry.value().clone())
    }

    pub fn insert(&self, url: impl Into<String>, etag: impl Into<String>, body: Arc<[u8]>) {
        self.entries.insert(
            url.into(),
            CachedEtagEntry {
                etag: etag.into(),
                body,
            },
        );
    }

    pub fn remove(&self, url: &str) -> Option<CachedEtagEntry> {
        self.entries.remove(url).map(|(_, entry)| entry)
    }

    pub fn clear(&self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Performs an HTTP GET with `If-None-Match` conditional caching.
///
/// Returns `(body, changed)`:
/// - On `304 Not Modified`, returns `(Arc::clone(&cached.body), false)` without copying the payload.
/// - On `200 OK`, reads the body into `Arc<[u8]>`, updates `cache` when an `ETag` response header
///   is present, and returns `(body, true)`.
pub async fn fetch_with_etag(
    client: &reqwest::Client,
    url: &str,
    headers: Option<HeaderMap>,
    cache: &EtagCache,
) -> anyhow::Result<(Arc<[u8]>, bool)> {
    let cached = cache.get(url);
    let mut req = client.get(url);

    let caller_set_if_none_match = headers
        .as_ref()
        .is_some_and(|h| h.contains_key(header::IF_NONE_MATCH));
    if let Some(hdrs) = headers {
        req = req.headers(hdrs);
    }
    if !caller_set_if_none_match
        && let Some(ref entry) = cached
        && !entry.etag.is_empty()
    {
        req = req.header(header::IF_NONE_MATCH, &entry.etag);
    }

    let resp = send_checked(req).await?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        if let Some(entry) = cached.or_else(|| cache.get(url)) {
            return Ok((Arc::clone(&entry.body), false));
        }
        anyhow::bail!(
            "received 304 Not Modified for {} without cached ETag entry",
            url
        );
    }

    let new_etag = resp
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let bytes = resp.bytes().await?;
    let body: Arc<[u8]> = Arc::from(bytes.as_ref());

    match new_etag {
        Some(etag) => cache.insert(url.to_owned(), etag, Arc::clone(&body)),
        None => {
            cache.remove(url);
        }
    }

    Ok((body, true))
}

/// Sends a JSON HTTP POST request checked via [`send_checked`] and returns the raw response bytes.
pub async fn post_json<T: serde::Serialize + ?Sized>(
    client: &reqwest::Client,
    url: &str,
    headers: Option<HeaderMap>,
    body: &T,
) -> anyhow::Result<Bytes> {
    let mut req = client.post(url);
    if let Some(hdrs) = headers {
        req = req.headers(hdrs);
    }
    let resp = send_checked(req.json(body)).await?;
    let bytes = resp.bytes().await?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 1024];
        let mut expected_total_len: Option<usize> = None;

        loop {
            let n = stream.read(&mut chunk).await.expect("read request chunk");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);

            if expected_total_len.is_none()
                && let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let body_start = hdr_end + 4;
                let headers_str = String::from_utf8_lossy(&buf[..hdr_end]);
                let content_len = headers_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                expected_total_len = Some(body_start + content_len);
            }

            if let Some(total) = expected_total_len
                && buf.len() >= total
            {
                break;
            }
        }

        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn test_fetch_with_etag_200_and_304_zero_copy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");
        let step = Arc::new(AtomicUsize::new(0));
        let step_srv = Arc::clone(&step);

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let req_text = read_http_request(&mut sock).await;
                let lower = req_text.to_ascii_lowercase();
                assert!(
                    lower.contains("cache-control: no-cache"),
                    "missing default Cache-Control header: {req_text}"
                );
                let expected_ua = format!("user-agent: {}", DEFAULT_USER_AGENT.to_ascii_lowercase());
                assert!(
                    lower.contains(&expected_ua),
                    "missing default Chrome/96 User-Agent header: {req_text}"
                );

                let idx = step_srv.fetch_add(1, Ordering::SeqCst);
                let resp = match idx {
                    0 => {
                        assert!(!lower.contains("if-none-match:"));
                        let body = b"rule-v1-payload";
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            std::str::from_utf8(body).unwrap()
                        )
                    }
                    1 => {
                        assert!(
                            lower.contains("if-none-match: \"v1\""),
                            "expected If-None-Match \"v1\" in request: {req_text}"
                        );
                        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                    _ => {
                        assert!(lower.contains("if-none-match: \"v1\""));
                        let body = b"rule-v2-updated";
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            std::str::from_utf8(body).unwrap()
                        )
                    }
                };
                sock.write_all(resp.as_bytes()).await.expect("write resp");
                let _ = sock.shutdown().await;
            }
        });

        let client = build_client(false).expect("build client");
        let cache = EtagCache::new();
        let url = format!("http://{addr}/rules");

        let (body1, changed1) = fetch_with_etag(&client, &url, None, &cache)
            .await
            .expect("first fetch");
        assert!(changed1);
        assert_eq!(&*body1, b"rule-v1-payload");
        assert_eq!(cache.get(&url).unwrap().etag, "\"v1\"");

        let (body2, changed2) = fetch_with_etag(&client, &url, None, &cache)
            .await
            .expect("second fetch 304");
        assert!(!changed2);
        assert_eq!(&*body2, b"rule-v1-payload");
        assert!(
            Arc::ptr_eq(&body1, &body2),
            "304 response must return zero-copy cloned Arc<[u8]>"
        );

        let (body3, changed3) = fetch_with_etag(&client, &url, None, &cache)
            .await
            .expect("third fetch updated");
        assert!(changed3);
        assert_eq!(&*body3, b"rule-v2-updated");
        assert_eq!(cache.get(&url).unwrap().etag, "\"v2\"");

        server.await.expect("server join");
    }

    #[tokio::test]
    async fn test_send_checked_truncates_error_to_512_chars_and_post_json() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            // Request 1: 502 Bad Gateway with >512 multi-byte UTF-8 chars
            {
                let (mut sock, _) = listener.accept().await.expect("accept 1");
                let _ = read_http_request(&mut sock).await;
                let long_body = "错".repeat(700);
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    long_body.len(),
                    long_body
                );
                sock.write_all(resp.as_bytes()).await.expect("write 502");
            }
            // Request 2: POST JSON returning 200 OK
            {
                let (mut sock, _) = listener.accept().await.expect("accept 2");
                let req = read_http_request(&mut sock).await;
                assert!(req.starts_with("POST /submit "));
                assert!(req.contains("\"node_id\":42"));
                let body = r#"{"ret":1}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.expect("write 200");
            }
        });

        let client = default_client();
        let err = send_checked(client.get(format!("http://{addr}/fail")))
            .await
            .expect_err("502 must fail");
        let msg = err.to_string();
        assert!(
            msg.starts_with("status 502 Bad Gateway: "),
            "unexpected format: {msg}"
        );
        let snippet = msg.strip_prefix("status 502 Bad Gateway: ").unwrap();
        assert_eq!(snippet.chars().count(), 512);
        assert!(snippet.chars().all(|c| c == '错'));

        let payload = serde_json::json!({ "node_id": 42, "alive": 7 });
        let out = post_json(client, &format!("http://{addr}/submit"), None, &payload)
            .await
            .expect("post_json 200");
        assert_eq!(&out[..], br#"{"ret":1}"#);

        server.await.expect("server join");
    }

    #[tokio::test]
    async fn test_unknown_status_code_and_unsolicited_304_handling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            // 1. Non-standard HTTP 599 status code -> "<unknown status code>"
            {
                let (mut sock, _) = listener.accept().await.expect("accept 1");
                let _ = read_http_request(&mut sock).await;
                let resp = "HTTP/1.1 599 Custom\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope";
                sock.write_all(resp.as_bytes()).await.expect("write 599");
            }
            // 2. Unsolicited 304 without prior cache entry
            {
                let (mut sock, _) = listener.accept().await.expect("accept 2");
                let req = read_http_request(&mut sock).await;
                assert!(req.to_ascii_lowercase().contains("x-soga-key: secret"));
                let resp = "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                sock.write_all(resp.as_bytes()).await.expect("write 304");
            }
        });

        let client = build_client(true).expect("build insecure client");
        let err599 = send_checked(client.get(format!("http://{addr}/599")))
            .await
            .expect_err("599 must fail");
        assert_eq!(err599.to_string(), "status 599 <unknown status code>: nope");

        let cache = EtagCache::new();
        let mut hdrs = HeaderMap::new();
        hdrs.insert("X-Soga-Key", HeaderValue::from_static("secret"));
        let err304 = fetch_with_etag(&client, &format!("http://{addr}/304"), Some(hdrs), &cache)
            .await
            .expect_err("unsolicited 304 must fail");
        assert!(err304.to_string().contains("304 Not Modified"));

        server.await.expect("server join");
    }

    #[tokio::test]
    async fn test_resolve_host_with_fallback_literal_and_hook() {
        assert_eq!(
            resolve_host_with_fallback("127.0.0.1").await.unwrap(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            resolve_host_with_fallback("[::1]").await.unwrap(),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
        assert!(resolve_host_with_fallback("   ").await.is_err());

        struct TestReqwestResolver;
        impl reqwest::dns::Resolve for TestReqwestResolver {
            fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async {
                    let addrs: Vec<std::net::SocketAddr> =
                        vec!["127.0.0.1:0".parse().unwrap()];
                    let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                })
            }
        }

        // A 64-char DNS label exceeds the 63-octet RFC 1035 wire label limit, so OS
        // `getaddrinfo` deterministically rejects it locally (even on hosts with Fake-IP DNS),
        // exercising the registered `DEFAULT_HOST_RESOLVER` fallback path.
        let unresolvable_host = format!("{}.soga.invalid", "x".repeat(64));
        let expected_host = unresolvable_host.clone();
        let fallback_fn: FallbackHostResolveFn = Arc::new(move |host: String| {
            let expected = expected_host.clone();
            Box::pin(async move {
                if host == expected {
                    Ok(vec!["127.0.0.1".parse::<IpAddr>().unwrap()])
                } else {
                    anyhow::bail!("unhandled host {host}")
                }
            })
        });
        install_default_dns_resolver(Arc::new(TestReqwestResolver), fallback_fn);

        let resolved = resolve_host_with_fallback(&unresolvable_host)
            .await
            .expect("fallback resolver should succeed");
        assert_eq!(resolved, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn test_send_checked_accepts_201_and_204_status_codes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");
        let srv = tokio::spawn(async move {
            for resp in [
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            ] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = read_http_request(&mut sock).await;
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let client = default_client();
        let r204 = send_checked(client.put(format!("http://{addr}/dns")))
            .await
            .expect("204 No Content must succeed");
        assert_eq!(r204.status().as_u16(), 204);
        let r201 = send_checked(client.post(format!("http://{addr}/create")))
            .await
            .expect("201 Created must succeed");
        assert_eq!(r201.status().as_u16(), 201);
        srv.await.unwrap();
    }
}
