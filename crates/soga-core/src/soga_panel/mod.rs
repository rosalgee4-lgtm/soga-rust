use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use http::{HeaderMap, HeaderValue};
use parking_lot::Mutex;
use reqwest::Client;
use serde::Deserialize;
use soga_common::http::{EtagCache, default_client, fetch_with_etag};
use soga_config::{Conf, SogaPanelConf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

pub mod access_log;

use crate::access_log::AccessLogRecord;
use access_log::{
    AccessLogBatchItem, PanelAccessLogBatcher, PanelLogCmd, PanelSubmitEndpoint,
    submit_access_log_protobuf_chunks,
};

const SOGA_PANEL_POLL_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Deserialize)]
struct RemoteConfigData {
    #[serde(default)]
    access_log_enable: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct RemoteConfigEnvelope {
    #[serde(default)]
    success: Option<bool>,
    #[serde(default)]
    msg: Option<String>,
    #[serde(default)]
    data: Option<RemoteConfigData>,
    #[serde(default)]
    access_log_enable: Option<bool>,
}

/// Encodes `soga_panel_key` into the standard Base64 `X-Soga-Key` HTTP header ().
pub fn build_soga_key_headers(raw_key: &str) -> Result<HeaderMap> {
    let b64 = BASE64_STANDARD.encode(raw_key.trim().as_bytes());
    let mut headers = HeaderMap::with_capacity(1);
    headers.insert(
        "X-Soga-Key",
        HeaderValue::from_str(&b64).context("invalid X-Soga-Key header value")?,
    );
    Ok(headers)
}

#[inline]
fn normalize_site_url(webapi_url: &str) -> String {
    webapi_url.trim().trim_end_matches('/').to_owned()
}

fn append_soga_endpoint_path(raw_url: &str, endpoint_path: &str) -> String {
    let trimmed = raw_url.trim();
    let clean_ep = endpoint_path.trim_start_matches('/');
    if let Ok(mut url) = reqwest::Url::parse(trimmed) {
        let base_path = url.path().trim_end_matches('/');
        let new_path = format!("{base_path}/{clean_ep}");
        url.set_path(&new_path);
        return url.into();
    }
    match trimmed.split_once('?') {
        Some((base, query)) => format!("{}/{clean_ep}?{query}", base.trim_end_matches('/')),
        None => format!("{}/{clean_ep}", trimmed.trim_end_matches('/')),
    }
}

fn default_submit_url(panel_conf: &SogaPanelConf) -> String {
    append_soga_endpoint_path(&panel_conf.url, "/soga/submitAccessLog")
}

fn get_config_url(panel_conf: &SogaPanelConf) -> String {
    append_soga_endpoint_path(&panel_conf.url, "/soga/getConfig")
}

/// Remote `soga_panel` control-plane telemetry service ():
/// - Activated when both `conf.soga_panel.url` and `conf.soga_panel.key` are non-empty.
/// - Authenticates via `X-Soga-Key: Base64::STANDARD(conf.soga_panel.key.trim())`.
/// - Polls `GET {url}/soga/getConfig` every 60 seconds (with ETag `304` support) to toggle
///   `access_log_enable` dynamically across all nodes.
/// - Submits chunks of up to `5,000` [`AccessLogBatchItem`]s encoded in Protobuf wire format
///   (`Content-Type: application/x-protobuf`, `X-Data-Version: v1`) to `POST {url}/soga/submitAccessLog`.
pub struct SogaPanelService {
    panel_conf: ArcSwap<SogaPanelConf>,
    client: Client,
    etag_cache: EtagCache,
    access_log_enable: AtomicBool,
    batcher: PanelAccessLogBatcher,
    batcher_rx: Mutex<Option<mpsc::Receiver<PanelLogCmd>>>,
}

impl SogaPanelService {
    pub fn new(conf: Arc<Conf>) -> Option<Arc<Self>> {
        if !conf.soga_panel.is_enabled() {
            return None;
        }
        let headers = build_soga_key_headers(&conf.soga_panel.key).ok()?;
        let submit_url = default_submit_url(&conf.soga_panel);
        let site_url = normalize_site_url(&conf.panel.webapi_url);
        let client = default_client().clone();

        let (batcher, rx) = PanelAccessLogBatcher::new_channel(
            client.clone(),
            PanelSubmitEndpoint {
                submit_url,
                site_url,
                headers,
            },
        );

        Some(Arc::new(Self {
            panel_conf: ArcSwap::from_pointee(conf.soga_panel.clone()),
            client,
            etag_cache: EtagCache::new(),
            access_log_enable: AtomicBool::new(false),
            batcher,
            batcher_rx: Mutex::new(Some(rx)),
        }))
    }

    pub fn update_conf(&self, conf: Arc<Conf>) {
        let next = conf.soga_panel.clone();
        if !next.is_enabled() {
            self.access_log_enable.store(false, Ordering::Relaxed);
            self.panel_conf.store(Arc::new(next));
            return;
        }

        if let Ok(headers) = build_soga_key_headers(&next.key) {
            let submit_url = default_submit_url(&next);
            let site_url = normalize_site_url(&conf.panel.webapi_url);
            self.batcher.update_endpoint(PanelSubmitEndpoint {
                submit_url,
                site_url,
                headers,
            });
        }
        self.etag_cache.clear();
        self.panel_conf.store(Arc::new(next));
    }

    #[inline]
    pub fn is_access_log_enabled(&self) -> bool {
        self.access_log_enable.load(Ordering::Relaxed)
    }

    /// Submits a snapshot slice of [`AccessLogBatchItem`]s in `5,000`-record Protobuf chunks ().
    pub async fn submit_access_log_items(&self, items: &[AccessLogBatchItem]) -> Result<()> {
        if items.is_empty() || !self.is_access_log_enabled() {
            return Ok(());
        }
        let ep = self.batcher.load_endpoint();
        submit_access_log_protobuf_chunks(
            &self.client,
            &ep.submit_url,
            &ep.headers,
            &ep.site_url,
            items,
        )
        .await
    }

    pub fn enqueue_access_log(&self, entry: AccessLogRecord) {
        if self.is_access_log_enabled() {
            self.batcher.enqueue(entry);
        }
    }

    pub fn enqueue_batch_item(&self, item: AccessLogBatchItem) {
        if self.is_access_log_enabled() {
            self.batcher.enqueue_item(item);
        }
    }

    pub async fn flush_access_logs(&self) {
        let pre_spawn_items = {
            let mut rx_guard = self.batcher_rx.lock();
            if let Some(ref mut rx) = *rx_guard {
                let mut drained = Vec::new();
                while let Ok(cmd) = rx.try_recv() {
                    match cmd {
                        PanelLogCmd::Item(it) => drained.push(it),
                        PanelLogCmd::Flush(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
                Some(drained)
            } else {
                None
            }
        };

        if let Some(items) = pre_spawn_items {
            if !items.is_empty() {
                let ep = self.batcher.load_endpoint();
                if let Err(err) = submit_access_log_protobuf_chunks(
                    &self.client,
                    &ep.submit_url,
                    &ep.headers,
                    &ep.site_url,
                    &items,
                )
                .await
                {
                    warn!("submit access log to soga_panel failed: {err:#}");
                }
            }
            return;
        }

        self.batcher.flush().await;
    }

    /// Executes a single `GET {url}/soga/getConfig` poll, updating `access_log_enable`
    /// while never allowing remote responses to override the local `submitAccessLog` endpoint.
    pub async fn poll_config_once(&self) -> Result<bool> {
        let pconf = self.panel_conf.load_full();
        if !pconf.is_enabled() {
            self.access_log_enable.store(false, Ordering::Relaxed);
            return Ok(false);
        }

        let headers = build_soga_key_headers(&pconf.key)?;
        let url = get_config_url(&pconf);
        let (body, changed) =
            fetch_with_etag(&self.client, &url, Some(headers), &self.etag_cache).await?;

        if !changed {
            return Ok(self.is_access_log_enabled());
        }

        let parsed: RemoteConfigEnvelope =
            serde_json::from_slice(&body).context("failed to decode /soga/getConfig JSON")?;

        if parsed.success == Some(false) {
            bail!(
                "soga panel getConfig returned success=false: {}",
                parsed.msg.unwrap_or_default()
            );
        }

        let enabled = if let Some(data) = parsed.data {
            data.access_log_enable
                .or(parsed.access_log_enable)
                .unwrap_or(false)
        } else {
            parsed.access_log_enable.unwrap_or(false)
        };

        let prev = self.access_log_enable.swap(enabled, Ordering::Relaxed);
        if prev != enabled {
            info!("soga panel access log enable: {enabled}");
        }
        Ok(enabled)
    }

    pub fn spawn_background_loops(
        self: &Arc<Self>,
        cancel: CancellationToken,
    ) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::with_capacity(2);

        if let Some(rx) = self.batcher_rx.lock().take() {
            handles.push(self.batcher.spawn_worker(rx, cancel.clone()));
        }

        let svc = Arc::clone(self);
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SOGA_PANEL_POLL_INTERVAL);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = svc.poll_config_once().await {
                            warn!("soga panel pull config failed: {err:?}");
                        }
                    }
                }
            }
        }));

        handles
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soga_panel::access_log::{
        ACCESS_LOG_DATA_VERSION_V1, ACCESS_LOG_PROTOBUF_CONTENT_TYPE, AccessLogConn,
        AccessLogNetwork, AccessLogSessionParams, decode_access_log_protobuf,
    };
    use soga_config::{CliArgs, load_with_env};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_soga_panel_x_soga_key_base64_get_config_and_protobuf_submit_access_log_roundtrip() {
        // Inactive when url or key is empty
        let disabled_conf = Arc::new(load_with_env(&CliArgs::default(), Some("node_id=1"), &[]).unwrap());
        assert!(SogaPanelService::new(disabled_conf).is_none());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_b64 = BASE64_STANDARD.encode("my_panel_secret_key");

        let server = tokio::spawn(async move {
            // 1. GET /soga/getConfig -> enables access log
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.starts_with("GET /soga/getConfig "));
                assert!(
                    req.to_ascii_lowercase()
                        .contains(&format!("x-soga-key: {}", expected_b64.to_ascii_lowercase()))
                );
                let body = r#"{"success":true,"data":{"access_log_enable":true,"access_log_url":"http://127.0.0.1:9/hijack"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. POST /soga/submitAccessLog -> receives `application/x-protobuf` + `X-Data-Version: v1`
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 1024];
                let mut header_end_pos = None;
                let mut expected_total = None;
                loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if expected_total.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end_pos = Some(pos);
                        let hdrs = String::from_utf8_lossy(&buf[..pos]);
                        let clen = hdrs
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + clen);
                    }
                    if let Some(exp) = expected_total
                        && buf.len() >= exp
                    {
                        break;
                    }
                }
                let hpos = header_end_pos.expect("HTTP headers present");
                let total = expected_total.unwrap();
                let hdrs = String::from_utf8_lossy(&buf[..hpos]);
                let hdrs_lower = hdrs.to_ascii_lowercase();
                assert!(hdrs.starts_with("POST /soga/submitAccessLog "));
                assert!(
                    hdrs_lower.contains(&format!("x-soga-key: {}", expected_b64.to_ascii_lowercase()))
                );
                assert!(
                    hdrs_lower.contains(&format!("content-type: {ACCESS_LOG_PROTOBUF_CONTENT_TYPE}")),
                    "missing protobuf Content-Type in headers:\n{hdrs}"
                );
                assert!(
                    hdrs_lower.contains(&format!("x-data-version: {ACCESS_LOG_DATA_VERSION_V1}")),
                    "missing X-Data-Version: v1 in headers:\n{hdrs}"
                );

                let proto_body = &buf[hpos + 4..total];
                let decoded = decode_access_log_protobuf(proto_body).unwrap();
                assert_eq!(decoded.site_url, "https://v2board.example.com");
                assert_eq!(decoded.base_time, 1_777_123_460_000);
                assert_eq!(decoded.entries.len(), 1);
                let entry = &decoded.entries[0];
                assert_eq!(entry.conn_id, 0xCAFE_BABE_1234_5678);
                assert_eq!(entry.start_delta_ms, 4_000);
                assert_eq!(entry.end_delta_ms, 0);
                assert!(entry.is_closed);
                assert_eq!(entry.network, 0);
                assert_eq!(entry.node_id, 1);
                assert_eq!(entry.user_id, 512);
                assert_eq!(entry.user_ip, Some("198.51.100.88".parse().unwrap()));
                assert_eq!(entry.host, "anthropic.com");
                assert_eq!(entry.dest_ip, Some("160.79.104.10".parse().unwrap()));
                assert_eq!(entry.dest_port, 443);
                assert_eq!(entry.upload_bytes, 12_345);
                assert_eq!(entry.download_bytes, 67_890);

                let body = r#"{"success":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let conf_str = format!(
            "node_id=1\nwebapi_url=https://v2board.example.com/\nsoga_panel_url=http://{addr}/\nsoga_panel_key=my_panel_secret_key"
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let svc = SogaPanelService::new(conf).expect("SogaPanelService enabled");
        assert!(!svc.is_access_log_enabled());

        assert!(svc.poll_config_once().await.unwrap());
        assert!(svc.is_access_log_enabled());

        let conn = Arc::new(AccessLogConn::new(AccessLogSessionParams {
            conn_id: Some(0xCAFE_BABE_1234_5678),
            start_time_ms: Some(1_777_123_456_000),
            network: AccessLogNetwork::Tcp,
            node_id: 1,
            user_id: 512,
            user_ip: "198.51.100.88".parse().unwrap(),
            host: "anthropic.com".to_owned(),
            dest_ip: Some("160.79.104.10".parse().unwrap()),
            dest_port: 443,
        }));
        svc.submit_access_log_items(&[AccessLogBatchItem {
            conn,
            upload_bytes: 12_345,
            download_bytes: 67_890,
            event_time_ms: 1_777_123_460_000,
            is_closed: true,
        }])
        .await
        .unwrap();

        server.await.unwrap();
    }

    #[test]
    fn test_soga_panel_urls_preserve_query_strings_and_subpaths() {
        let conf_q = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\nsoga_panel_url=https://panel.example.com/api/v1/?token=sec123&env=prod\nsoga_panel_key=k"),
            &[],
        )
        .unwrap();
        assert_eq!(
            get_config_url(&conf_q.soga_panel),
            "https://panel.example.com/api/v1/soga/getConfig?token=sec123&env=prod"
        );
        assert_eq!(
            default_submit_url(&conf_q.soga_panel),
            "https://panel.example.com/api/v1/soga/submitAccessLog?token=sec123&env=prod"
        );

        let conf_root_q = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\nsoga_panel_url=https://panel.example.com?auth=xyz\nsoga_panel_key=k"),
            &[],
        )
        .unwrap();
        assert_eq!(
            get_config_url(&conf_root_q.soga_panel),
            "https://panel.example.com/soga/getConfig?auth=xyz"
        );
        assert_eq!(
            default_submit_url(&conf_root_q.soga_panel),
            "https://panel.example.com/soga/submitAccessLog?auth=xyz"
        );
    }
}
