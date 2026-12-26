use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::Value;
use soga_config::{CliArgs, NodeSpec, ServerType, load_with_env};
use soga_core::{NodeRuntime, Services};
use soga_panel::{NodeStatusReport, Panel, filter_submit_batch};
use soga_proxy::protocol::shadowsocks::{
    ShadowsocksMethod, ShadowsocksOutbound, ShadowsocksOutboundConfig,
};
use soga_proxy::protocol::vless::{VlessOutbound, VlessOutboundConfig};
use soga_proxy::{ConnectionMeta, OutboundConnector, TargetAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Clone, Debug)]
struct CapturedRequest {
    path: String,
    node_id: String,
    node_type: String,
    body: String,
}

async fn spawn_tcp_echo_server() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo listener");
    let addr = listener.local_addr().expect("echo local_addr");
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    (addr, stop_tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_e2e_multi_protocol_soga_v1_panel_vless_ss_audit_access_log_and_telemetry() {
    // Allocate two ephemeral free ports for Node 101 (VLESS) and Node 102 (Shadowsocks)
    let port_vless = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let port_ss = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let (echo_addr, echo_stop_tx) = spawn_tcp_echo_server().await;
    let user_uuid = Uuid::parse_str("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
    let ss_user_pw = "soga-v3-e2e-user-secret";

    // Spawn mock `soga-v1` HTTP panel supporting ETag 304, multi-node headers (`node-id`, `node-type`),
    // users, auditRules, traffic, aliveIp, auditLog, and status endpoints.
    let panel_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock panel");
    let panel_addr = panel_listener.local_addr().unwrap();
    let captured_posts: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_304 = Arc::new(AtomicUsize::new(0));
    let (panel_stop_tx, mut panel_stop_rx) = tokio::sync::oneshot::channel::<()>();

    {
        let captured_posts = captured_posts.clone();
        let hits_304 = hits_304.clone();
        let vless_uuid_str = user_uuid.to_string();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut panel_stop_rx => break,
                    accepted = panel_listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break };
                        let captured_posts = captured_posts.clone();
                        let hits_304 = hits_304.clone();
                        let vless_uuid_str = vless_uuid_str.clone();
                        tokio::spawn(async move {
                            // Read raw request including If-None-Match
                            let mut raw = Vec::with_capacity(4096);
                            let mut tmp = [0u8; 1024];
                            let mut h_end = None;
                            let mut c_len = 0usize;
                            loop {
                                let Ok(n) = sock.read(&mut tmp).await else { return };
                                if n == 0 { break; }
                                raw.extend_from_slice(&tmp[..n]);
                                if h_end.is_none()
                                    && let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    h_end = Some(p + 4);
                                    for line in String::from_utf8_lossy(&raw[..p]).lines().skip(1) {
                                        if let Some((k, v)) = line.split_once(':')
                                            && k.trim().eq_ignore_ascii_case("content-length")
                                        {
                                            c_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                                if let Some(end) = h_end
                                    && raw.len() >= end + c_len
                                {
                                    break;
                                }
                            }
                            let Some(end) = h_end else { return };
                            let head = String::from_utf8_lossy(&raw[..end - 4]);
                            let mut lines = head.lines();
                            let Some(req_line) = lines.next() else { return };
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("").to_owned();
                            let path = parts.next().unwrap_or("").to_owned();
                            let mut hdrs = HashMap::new();
                            for l in lines {
                                if let Some((k, v)) = l.split_once(':') {
                                    hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                                }
                            }
                            let node_id = hdrs.get("node-id").cloned().unwrap_or_default();
                            let node_type = hdrs.get("node-type").cloned().unwrap_or_default();
                            let if_none_match = hdrs.get("if-none-match").cloned().unwrap_or_default();
                            let body_str = String::from_utf8_lossy(&raw[end..end + c_len]).into_owned();

                            if method == "POST" {
                                captured_posts.lock().push(CapturedRequest {
                                    path: path.clone(),
                                    node_id: node_id.clone(),
                                    node_type: node_type.clone(),
                                    body: body_str,
                                });
                            }

                            let etag = format!("\"{node_type}-{node_id}-{path}\"");
                            if method == "GET" && if_none_match == etag {
                                hits_304.fetch_add(1, Ordering::SeqCst);
                                let resp = format!("HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                let _ = sock.write_all(resp.as_bytes()).await;
                                return;
                            }

                            let json_body = match path.as_str() {
                                "/api/v1/node" => {
                                    if node_id == "101" {
                                        format!(
                                            r#"{{"code":0,"data":{{"basic":{{"pull_interval":60,"push_interval":60,"speed_limit":0}},"config":{{"port":{port_vless},"stream_type":"tcp","tls_type":"none"}}}}}}"#
                                        )
                                    } else {
                                        format!(
                                            r#"{{"code":0,"data":{{"basic":{{"pull_interval":60,"push_interval":60,"speed_limit":0}},"config":{{"port":{port_ss},"cipher":"aes-256-gcm"}}}}}}"#
                                        )
                                    }
                                }
                                "/api/v1/users" => {
                                    if node_id == "101" {
                                        format!(
                                            r#"{{"code":0,"data":[{{"id":701,"uuid":"{vless_uuid_str}","speed_limit":0,"device_limit":5,"tcp_limit":20}}]}}"#
                                        )
                                    } else {
                                        format!(
                                            r#"{{"code":0,"data":[{{"id":702,"password":"{ss_user_pw}","speed_limit":0,"device_limit":5,"tcp_limit":20}}]}}"#
                                        )
                                    }
                                }
                                "/api/v1/audit_rules" => {
                                    r#"{"code":0,"data":[{"id":88,"rule":"domain:blocked-audit.localhost"}]}"#
                                        .to_owned()
                                }
                                "/api/v1/white_list" => r#"{"code":0,"data":[]}"#.to_owned(),
                                _ => r#"{"code":0,"message":"ok"}"#.to_owned(),
                            };

                            let resp = if method == "GET" {
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                                    json_body.len()
                                )
                            } else {
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                                    json_body.len()
                                )
                            };
                            let _ = sock.write_all(resp.as_bytes()).await;
                        });
                    }
                }
            }
        });
    }

    let tmp_dir = std::env::temp_dir().join(format!("soga-e2e-{}", Uuid::new_v4()));
    let access_dir = tmp_dir.join("access");
    std::fs::create_dir_all(&access_dir).unwrap();

    // Note: `ban_private_ip=false` so our local `127.0.0.1` echo target is permitted cleanly!
    let conf_text = format!(
        "type=soga-v1\n\
         api=webapi\n\
         webapi_url=http://{panel_addr}\n\
         webapi_key=e2e-secret-key\n\
         nodes=vless:101;ss:102\n\
         listen=127.0.0.1\n\
         ban_private_ip=false\n\
         submit_traffic_min_traffic=0\n\
         submit_alive_ip_min_traffic=0\n\
         access_log_enable=true\n\
         access_log_mode=local\n\
         access_log_dir={}\n",
        access_dir.display()
    );

    let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_text), &[]).expect("load e2e conf"));
    assert_eq!(
        conf.nodes,
        vec![
            NodeSpec::new(101, ServerType::Vless),
            NodeSpec::new(102, ServerType::Ss),
        ]
    );

    let panel = Panel::new(&conf).expect("init soga-v1 panel");
    let services = Services::new(conf.clone()).await.expect("init Services");

    // 1. Pull initial PanelData for both multi-protocol nodes & verify ETag 304 cache on second pull
    let data_vless = panel.pull(101, ServerType::Vless).await.expect("pull vless 101");
    let data_ss = panel.pull(102, ServerType::Ss).await.expect("pull ss 102");
    let data_vless_cached = panel.pull(101, ServerType::Vless).await.expect("pull vless 304");
    assert_eq!(data_vless, data_vless_cached);
    assert!(hits_304.load(Ordering::SeqCst) >= 4, "expected 4 GET endpoints cached via 304");

    // 2. Spawn live NodeRuntime instances for both VLESS (101) and Shadowsocks (102)
    let rt_vless = NodeRuntime::spawn_or_reconcile(
        None,
        NodeSpec::new(101, ServerType::Vless),
        &data_vless,
        &services,
    )
    .await
    .expect("spawn vless runtime");

    let rt_ss = NodeRuntime::spawn_or_reconcile(
        None,
        NodeSpec::new(102, ServerType::Ss),
        &data_ss,
        &services,
    )
    .await
    .expect("spawn ss runtime");

    // 3. Relay real VLESS TCP traffic through Node 101 -> local echo target
    let vless_client = VlessOutbound::new(VlessOutboundConfig {
        server_addr: TargetAddr::new("127.0.0.1", port_vless),
        uuid: *user_uuid.as_bytes(),
        flow: None,
        encryption: None,
    })
    .unwrap();
    let meta = ConnectionMeta::new("127.0.0.1:50000".parse().unwrap(), "tcp");
    let target_echo = TargetAddr::from(echo_addr);
    let mut vless_stream = vless_client
        .connect_stream(&target_echo, &meta)
        .await
        .expect("vless connect_stream");
    let payload_1 = b"hello-through-soga-v3-vless-node-101!";
    vless_stream.write_all(payload_1).await.unwrap();
    vless_stream.flush().await.unwrap();
    let mut echoed_1 = vec![0u8; payload_1.len()];
    vless_stream.read_exact(&mut echoed_1).await.unwrap();
    assert_eq!(&echoed_1, payload_1);
    let _ = vless_stream.shutdown().await;
    drop(vless_stream);

    // 4. Relay real Shadowsocks AEAD (`aes-256-gcm`) TCP traffic through Node 102 -> local echo target
    let ss_client = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
        server_addr: TargetAddr::new("127.0.0.1", port_ss),
        method: ShadowsocksMethod::from_name("aes-256-gcm").unwrap(),
        password: ss_user_pw.to_owned(),
    })
    .unwrap();
    let mut ss_stream = ss_client
        .connect_stream(&target_echo, &meta)
        .await
        .expect("ss connect_stream");
    let payload_2 = b"hello-through-soga-v3-shadowsocks-node-102!";
    ss_stream.write_all(payload_2).await.unwrap();
    ss_stream.flush().await.unwrap();
    let mut echoed_2 = vec![0u8; payload_2.len()];
    ss_stream.read_exact(&mut echoed_2).await.unwrap();
    assert_eq!(&echoed_2, payload_2);
    let _ = ss_stream.shutdown().await;
    drop(ss_stream);

    // 5. Trigger Stage-5 panel audit rule (`domain:blocked-audit.localhost`, id=88) through VLESS Node 101
    let forbidden_target = TargetAddr::new("sub.blocked-audit.localhost", 443);
    if let Ok(mut blocked_stream) = vless_client.connect_stream(&forbidden_target, &meta).await {
        let _ = blocked_stream.write_all(b"probe").await;
        let _ = blocked_stream.flush().await;
        let mut buf = [0u8; 32];
        // Dispatcher rejects & closes stream upon audit rule 88 trigger
        let n = tokio::time::timeout(Duration::from_secs(2), blocked_stream.read(&mut buf))
            .await
            .unwrap_or(Ok(0))
            .unwrap_or(0);
        assert_eq!(n, 0, "audited domain must not relay payload");
    }

    tokio::time::sleep(Duration::from_millis(80)).await;

    // 6. Zero-downtime hot reconcile check (same topology -> no socket rebind, traffic preserved)
    let rt_vless_reconciled = NodeRuntime::spawn_or_reconcile(
        Some(&rt_vless),
        NodeSpec::new(101, ServerType::Vless),
        &data_vless,
        &services,
    )
    .await
    .expect("zero-downtime reconcile");
    assert!(Arc::ptr_eq(&rt_vless, &rt_vless_reconciled));

    // 7. Drain & submit traffic, alive IPs, audit logs, and host status to mock `soga-v1` panel
    let batch_101 = filter_submit_batch(&rt_vless.drain_submit_batch(false), 0.0, 0.0);
    let batch_102 = filter_submit_batch(&rt_ss.drain_submit_batch(false), 0.0, 0.0);

    assert_eq!(batch_101.traffic.len(), 1);
    assert_eq!(batch_101.traffic[0].user_id, 701);
    assert!(batch_101.traffic[0].up >= payload_1.len() as u64);
    assert!(batch_101.traffic[0].down >= payload_1.len() as u64);
    assert!(
        batch_101
            .audit_logs
            .iter()
            .any(|l| l.user_id == 701 && l.audit_id == 88),
        "expected audit rule 88 trigger for uid 701, got {:?}",
        batch_101.audit_logs
    );

    assert_eq!(batch_102.traffic.len(), 1);
    assert_eq!(batch_102.traffic[0].user_id, 702);
    assert!(batch_102.traffic[0].up >= payload_2.len() as u64);
    assert!(batch_102.traffic[0].down >= payload_2.len() as u64);

    panel
        .submit(101, ServerType::Vless, &batch_101)
        .await
        .expect("submit node 101");
    panel
        .submit(102, ServerType::Ss, &batch_102)
        .await
        .expect("submit node 102");

    let status = NodeStatusReport::collect().await.expect("collect host status");
    panel
        .submit_status(101, ServerType::Vless, &status)
        .await
        .expect("submit status 101");

    // Verify captured HTTP POSTs on `soga-v1` mock panel
    {
        let posts = captured_posts.lock();
        assert!(
            posts
                .iter()
                .any(|p| p.path == "/api/v1/traffic" && p.node_id == "101" && p.node_type == "vless")
        );
        assert!(
            posts.iter().any(|p| p.path == "/api/v1/traffic"
                && p.node_id == "102"
                && p.node_type == "shadowsocks")
        );
        assert!(
            posts
                .iter()
                .any(|p| p.path == "/api/v1/alive_ip" && p.node_id == "101")
        );
        assert!(
            posts
                .iter()
                .any(|p| p.path == "/api/v1/audit_log" && p.node_id == "101")
        );
        let status_post = posts
            .iter()
            .find(|p| p.path == "/api/v1/status" && p.node_id == "101")
            .expect("status post");
        let parsed_status: Value = serde_json::from_str(&status_post.body).unwrap();
        assert!(
            parsed_status
                .get("mem")
                .and_then(|m| m.get("total"))
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        );
    }

    // 8. Flush access log & verify 8-field pipe-separated local access log lines
    services.access_log.flush().await;
    let mut found_access_lines = String::new();
    for entry in std::fs::read_dir(&access_dir).unwrap().flatten() {
        if entry.path().extension().and_then(|e| e.to_str()) == Some("log") {
            found_access_lines.push_str(&std::fs::read_to_string(entry.path()).unwrap());
        }
    }
    assert!(
        found_access_lines.contains("|101|701|127.0.0.1|") && found_access_lines.contains("|102|702|127.0.0.1|"),
        "expected 8-field access log records for nodes 101 & 102, got: {found_access_lines}"
    );
    for line in found_access_lines.lines().filter(|l| !l.trim().is_empty()) {
        assert_eq!(line.split('|').count(), 8, "access log line must have 8 pipe fields: {line}");
    }

    // Clean shutdown
    rt_vless.shutdown().await;
    rt_ss.shutdown().await;
    services.shutdown().await;
    let _ = echo_stop_tx.send(());
    let _ = panel_stop_tx.send(());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
