//! 端到端内存管道协议测试：覆盖握手、视图动作、流式更新、剪贴板/外部打开、MCP 工具与优雅关闭。
//! @author kongweiguang

use kerminal_plugin_net_scanner::{
    config::{PLUGIN_ID, PLUGIN_VERSION, VIEW_ID},
    controller::Controller,
    entry::serve,
    error::ERROR_SAFETY_REJECTED,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
    net::TcpListener,
};

struct RpcClient {
    writer: tokio::io::WriteHalf<DuplexStream>,
    reader: BufReader<tokio::io::ReadHalf<DuplexStream>>,
    next_id: u64,
}

impl RpcClient {
    fn new(stream: DuplexStream) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            writer: write_half,
            reader: BufReader::new(read_half),
            next_id: 1,
        }
    }

    async fn send_frame(&mut self, value: &Value) {
        let mut bytes = serde_json::to_vec(value).unwrap();
        bytes.push(b'\n');
        self.writer.write_all(&bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn read_frame(&mut self) -> Value {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).await.unwrap();
        assert!(n > 0, "unexpected EOF from sidecar");
        serde_json::from_str(&line).unwrap()
    }

    /// 发送宿主请求并等待对应响应；期间自动回复插件发来的宿主请求（如 `clipboard.write` / `shell.openExternal`），
    /// 并收集过程中收到的通知帧与插件宿主请求。
    async fn call_with_intercept(
        &mut self,
        method: &str,
        params: Value,
    ) -> (Value, Vec<Value>, Vec<Value>) {
        let id = format!("h:{}", self.next_id);
        self.next_id += 1;
        self.send_frame(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .await;

        let mut notifications = Vec::new();
        let mut host_requests = Vec::new();
        loop {
            let msg = self.read_frame().await;
            if msg.get("id").and_then(Value::as_str) == Some(id.as_str()) {
                return (msg, notifications, host_requests);
            }
            if let Some(req_id) = msg.get("id").and_then(Value::as_str)
                && msg.get("method").is_some()
            {
                host_requests.push(msg.clone());
                self.send_frame(&json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {},
                }))
                .await;
            } else {
                notifications.push(msg);
            }
        }
    }
}

#[tokio::test]
async fn full_rpc_lifecycle_view_actions_and_mcp_tools() {
    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let controller = Controller::new();
    let ctrl_for_server = controller.clone();
    let server_task =
        tokio::spawn(async move { serve(&ctrl_for_server, server_read, server_write).await });

    let mut client = RpcClient::new(client_stream);

    // 1. initialize + initialized + $/ping
    let (init_resp, _, _) = client
        .call_with_intercept(
            "initialize",
            json!({
                "protocol": 1,
                "host_api": "1.1.0",
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "locale": "en",
                "theme": "dark",
                "data_dir": "/tmp/kerminal-test",
                "generation": 1
            }),
        )
        .await;
    assert_eq!(init_resp["result"]["plugin"]["id"], PLUGIN_ID);

    client
        .send_frame(&json!({
            "jsonrpc": "2.0",
            "method": "initialized",
            "params": {}
        }))
        .await;

    let (ping_resp, _, _) = client.call_with_intercept("$/ping", json!({})).await;
    assert!(ping_resp.get("result").is_some());

    // 2. view.open
    let (open_resp, _, _) = client
        .call_with_intercept(
            "view.open",
            json!({
                "view": VIEW_ID,
                "instance": "inst-1",
                "scope": { "kind": "window" }
            }),
        )
        .await;
    assert_eq!(open_resp["result"]["data"]["ports_preset"], "common");
    assert!(
        open_resp["result"]["data"]["lan_subnet_options"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );

    // 3. 启动本地 HTTP 测试监听端口，用 view.action 扫描并等待流式 view.update 完成
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        // 接受扫描连接与后续 view diag / mcp diag 探活连接
        for _ in 0..16 {
            if let Ok((mut stream, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt as _;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nServer: KerminalTest\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            }
        }
    });

    let (start_resp, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-1",
                "action": "ports-start",
                "data": {
                    "ports_host": "127.0.0.1",
                    "ports_preset": "custom",
                    "ports_expr": open_port.to_string(),
                    "ports_timeout_ms": "500",
                    "ports_probe_banner": true
                }
            }),
        )
        .await;
    assert_eq!(start_resp["result"]["patch"]["ports_scanning"], true);

    // 读取流式 view.update 直到 ports_scanning == false
    let mut final_ports_patch = Value::Null;
    for _ in 0..20 {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(3), client.read_frame())
            .await
            .expect("timed out waiting for streamed port scan update");
        if msg.get("method").and_then(Value::as_str) == Some("view.update") {
            let patch = &msg["params"]["patch"];
            if patch.get("ports_scanning").and_then(Value::as_bool) == Some(false) {
                final_ports_patch = patch.clone();
                break;
            }
        }
    }
    assert_eq!(final_ports_patch["ports_has_results"], true);
    assert_eq!(
        final_ports_patch["ports_items"][0]["key"],
        open_port.to_string()
    );

    // 4. 选中端口 -> 检查详情与允许浏览器打开
    let (sel_resp, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-1",
                "action": "ports-select-item",
                "item_key": open_port.to_string(),
                "data": {}
            }),
        )
        .await;
    assert_eq!(sel_resp["result"]["patch"]["ports_has_selection"], true);
    assert_eq!(
        sel_resp["result"]["patch"]["ports_sel_can_open_browser"],
        true
    );

    // 5. 行内复制触发宿主 clipboard.write
    let (copy_resp, _, host_reqs) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-1",
                "action": "ports-copy-item",
                "item_key": open_port.to_string(),
                "data": {}
            }),
        )
        .await;
    assert_eq!(
        copy_resp["result"]["patch"]["ports_copied_key"],
        open_port.to_string()
    );
    assert!(host_reqs.iter().any(|r| {
        r["method"] == "clipboard.write" && r["params"]["text"] == format!("127.0.0.1:{open_port}")
    }));

    // 6. 在浏览器打开触发宿主 shell.openExternal
    let (_open_ext_resp, _, host_reqs) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-1",
                "action": "ports-open-browser",
                "data": {}
            }),
        )
        .await;
    assert!(host_reqs.iter().any(|r| {
        r["method"] == "shell.openExternal"
            && r["params"]["url"] == format!("http://127.0.0.1:{open_port}")
    }));

    // 7. 局域网网卡刷新与安全门禁：公网 CIDR 返回业务错误 -32101
    let (refresh_resp, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-1",
                "action": "lan-refresh-ifaces",
                "data": {}
            }),
        )
        .await;
    assert!(
        refresh_resp["result"]["patch"]["lan_subnet_options"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );

    let (lan_err_resp, notifs, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-1",
                "action": "lan-start",
                "data": {
                    "lan_selected_subnet": "__custom__",
                    "lan_custom_cidr": "8.8.8.0/24",
                    "lan_timeout_ms": "300"
                }
            }),
        )
        .await;
    assert_eq!(lan_err_resp["error"]["code"], ERROR_SAFETY_REJECTED);
    assert!(
        notifs.iter().any(|n| {
            n["method"] == "view.update" && n["params"]["patch"]["show_error"] == true
        })
    );

    // 7b. 网络诊断视图动作验证（异步启动立即返回 diag_running: true，随后推送结果）
    let (diag_view_resp, diag_notifs, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-1",
                "action": "diag-run",
                "data": {
                    "diag_target": "127.0.0.1",
                    "diag_port": open_port.to_string(),
                    "diag_check_tls": false
                }
            }),
        )
        .await;
    assert_eq!(diag_view_resp["result"]["patch"]["diag_running"], true);
    let mut final_diag_patch = diag_notifs
        .into_iter()
        .filter(|m| m.get("method").and_then(Value::as_str) == Some("view.update"))
        .map(|m| m["params"]["patch"].clone())
        .find(|p| p.get("diag_running").and_then(Value::as_bool) == Some(false))
        .unwrap_or(Value::Null);
    if final_diag_patch.is_null() {
        for _ in 0..10 {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), client.read_frame())
                .await
                .expect("timed out waiting for streamed diag update");
            if msg.get("method").and_then(Value::as_str) == Some("view.update") {
                let patch = &msg["params"]["patch"];
                if patch.get("diag_running").and_then(Value::as_bool) == Some(false) {
                    final_diag_patch = patch.clone();
                    break;
                }
            }
        }
    }
    assert_eq!(final_diag_patch["diag_has_result"], true);
    assert_eq!(final_diag_patch["diag_ipv4"], "127.0.0.1");

    // 8. MCP 工具契约验证：scan_ports, scan_lan(公网拒绝), diagnose_host
    let (mcp_ports, _, _) = client
        .call_with_intercept(
            "mcp.call",
            json!({
                "tool": "scan_ports",
                "arguments": {
                    "host": "127.0.0.1",
                    "ports": open_port.to_string(),
                    "timeout_ms": 500,
                    "probe_banner": true
                }
            }),
        )
        .await;
    assert_eq!(mcp_ports["result"]["is_error"], false);
    assert_eq!(
        mcp_ports["result"]["structured_content"]["open_ports"][0]["port"],
        open_port
    );

    let (mcp_lan_blocked, _, _) = client
        .call_with_intercept(
            "mcp.call",
            json!({
                "tool": "scan_lan",
                "arguments": {
                    "cidr": "8.8.8.0/24"
                }
            }),
        )
        .await;
    assert_eq!(mcp_lan_blocked["result"]["is_error"], true);

    let (mcp_diag, _, _) = client
        .call_with_intercept(
            "mcp.call",
            json!({
                "tool": "diagnose_host",
                "arguments": {
                    "target": "127.0.0.1",
                    "port": open_port,
                    "check_tls": false
                }
            }),
        )
        .await;
    assert_eq!(mcp_diag["result"]["is_error"], false);
    assert_eq!(
        mcp_diag["result"]["structured_content"]["rtt"]["succeeded"],
        4
    );

    // 9. view.snapshot + view.close + shutdown
    let (snap_resp, _, _) = client.call_with_intercept("view.snapshot", json!({})).await;
    assert_eq!(snap_resp["result"]["state_version"], 1);

    let (close_resp, _, _) = client
        .call_with_intercept("view.close", json!({ "instance": "inst-1" }))
        .await;
    assert_eq!(close_resp["result"]["state_version"], 1);

    let (shutdown_resp, _, _) = client.call_with_intercept("shutdown", json!({})).await;
    assert!(shutdown_resp.get("result").is_some());

    accept_task.abort();
    let serve_result = server_task.await.unwrap();
    assert!(serve_result.is_ok(), "serve should shut down cleanly");
}

/// 回归测试：多开放端口高并发扫描时，流式进度补丁严格有序，绝不出现 `ports_scanning: true`
/// 在终态 `ports_scanning: false` 之后到达而导致 UI 永久转圈。
#[tokio::test]
async fn ordered_streaming_patches_never_end_with_scanning_true() {
    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let controller = Controller::new();
    let ctrl_for_server = controller.clone();
    let server_task =
        tokio::spawn(async move { serve(&ctrl_for_server, server_read, server_write).await });

    let mut client = RpcClient::new(client_stream);
    let _ = client
        .call_with_intercept(
            "initialize",
            json!({
                "protocol": 1,
                "host_api": "1.1.0",
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "locale": "en",
                "theme": "dark",
                "data_dir": "/tmp/kerminal-test",
                "generation": 1
            }),
        )
        .await;
    client
        .send_frame(&json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }))
        .await;
    let _ = client
        .call_with_intercept(
            "view.open",
            json!({ "view": VIEW_ID, "instance": "inst-order", "scope": { "kind": "window" } }),
        )
        .await;

    // 启动 4 个真实本地监听端口，触发多条并发进度补丁 + 最终完成补丁。
    let mut listeners = Vec::new();
    let mut open_ports = Vec::new();
    for _ in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        open_ports.push(l.local_addr().unwrap().port());
        listeners.push(l);
    }
    let accept_handles: Vec<_> = listeners
        .into_iter()
        .map(|l| {
            tokio::spawn(async move {
                let _ = l.accept().await;
            })
        })
        .collect();

    // 额外混入若干已关闭端口制造混合进度流。
    let mut port_exprs: Vec<String> = open_ports.iter().map(u16::to_string).collect();
    for _ in 0..4 {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        port_exprs.push(tmp.local_addr().unwrap().port().to_string());
    }

    let (start_resp, initial_notifs, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-order",
                "action": "ports-start",
                "data": {
                    "ports_host": "127.0.0.1",
                    "ports_preset": "custom",
                    "ports_expr": port_exprs.join(","),
                    "ports_timeout_ms": "400",
                    "ports_probe_banner": false
                }
            }),
        )
        .await;
    assert_eq!(start_resp["result"]["patch"]["ports_scanning"], true);

    let mut scanning_sequence = Vec::new();
    for msg in initial_notifs {
        if msg.get("method").and_then(Value::as_str) == Some("view.update")
            && let Some(flag) = msg["params"]["patch"]
                .get("ports_scanning")
                .and_then(Value::as_bool)
        {
            scanning_sequence.push(flag);
        }
    }

    while !scanning_sequence.contains(&false) {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(3), client.read_frame())
            .await
            .expect("timed out waiting for terminal ports_scanning=false patch");
        if msg.get("method").and_then(Value::as_str) == Some("view.update")
            && let Some(flag) = msg["params"]["patch"]
                .get("ports_scanning")
                .and_then(Value::as_bool)
        {
            scanning_sequence.push(flag);
        }
    }

    // 再短时等待确认终态之后不会再冒出任何迟到的 `ports_scanning: true`。
    while let Ok(msg) =
        tokio::time::timeout(std::time::Duration::from_millis(120), client.read_frame()).await
    {
        if msg.get("method").and_then(Value::as_str) == Some("view.update")
            && let Some(flag) = msg["params"]["patch"]
                .get("ports_scanning")
                .and_then(Value::as_bool)
        {
            scanning_sequence.push(flag);
        }
    }

    assert!(!scanning_sequence.is_empty());
    assert_eq!(
        scanning_sequence.last(),
        Some(&false),
        "terminal patch must be ports_scanning=false, got {scanning_sequence:?}"
    );
    let first_false = scanning_sequence
        .iter()
        .position(|flag| !*flag)
        .expect("must observe ports_scanning=false");
    assert!(
        scanning_sequence[first_false..].iter().all(|flag| !*flag),
        "no ports_scanning=true patch may arrive after false: {scanning_sequence:?}"
    );

    // 确认最终开放端口数完整无缺失。
    let st = controller.ports.lock().await;
    assert!(!st.scanning);
    assert_eq!(st.open_ports.len(), 4);
    drop(st);

    for h in accept_handles {
        h.abort();
    }
    let _ = client.call_with_intercept("shutdown", json!({})).await;
    assert!(server_task.await.unwrap().is_ok());
}

/// 回归测试：Tab 3 `diag-stop` 可取消挂起中的 TLS 诊断并递增 `run_id`，防止迟到补丁回写忙碌或错误状态。
#[tokio::test]
async fn diag_stop_cancels_running_diagnosis_cleanly() {
    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let controller = Controller::new();
    let ctrl_for_server = controller.clone();
    let server_task =
        tokio::spawn(async move { serve(&ctrl_for_server, server_read, server_write).await });

    let mut client = RpcClient::new(client_stream);
    let _ = client
        .call_with_intercept(
            "initialize",
            json!({
                "protocol": 1,
                "host_api": "1.1.0",
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "locale": "en",
                "theme": "dark",
                "data_dir": "/tmp/kerminal-test",
                "generation": 1
            }),
        )
        .await;
    client
        .send_frame(&json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }))
        .await;
    let _ = client
        .call_with_intercept(
            "view.open",
            json!({ "view": VIEW_ID, "instance": "inst-diag", "scope": { "kind": "window" } }),
        )
        .await;

    // 启动一个接受连接但永不回复 TLS 握手的本地监听器，确保诊断在 TLS 阶段稳定挂起等待取消。
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    let stall_server = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..8 {
            if let Ok((stream, _)) = stall_listener.accept().await {
                held.push(stream);
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        drop(held);
    });

    let (run_resp, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-diag",
                "action": "diag-run",
                "data": {
                    "diag_target": "127.0.0.1",
                    "diag_port": stall_port.to_string(),
                    "diag_check_tls": true
                }
            }),
        )
        .await;
    assert_eq!(run_resp["result"]["patch"]["diag_running"], true);
    let run_id_after_start = controller.diag.lock().await.run_id;

    let (stop_resp, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-diag",
                "action": "diag-stop",
                "data": {}
            }),
        )
        .await;
    assert_eq!(stop_resp["result"]["patch"]["diag_running"], false);

    let diag_state = controller.diag.lock().await;
    assert!(!diag_state.running);
    assert!(
        diag_state.run_id > run_id_after_start,
        "diag-stop must increment run_id"
    );
    drop(diag_state);

    // 短时监听确认停止后不会收到迟到的 diag_running=true 或错误补丁。
    while let Ok(msg) =
        tokio::time::timeout(std::time::Duration::from_millis(120), client.read_frame()).await
    {
        if msg.get("method").and_then(Value::as_str) == Some("view.update") {
            let patch = &msg["params"]["patch"];
            assert_ne!(patch.get("diag_running"), Some(&Value::Bool(true)));
            assert_ne!(patch.get("show_error"), Some(&Value::Bool(true)));
        }
    }

    stall_server.abort();
    let _ = client.call_with_intercept("shutdown", json!({})).await;
    assert!(server_task.await.unwrap().is_ok());
}

/// 端到端闭环测试：验证 `hosts.list` 自动同步与手动刷新、从已保存主机填入端口扫描/连接诊断、
/// 局域网设备 -> 端口扫描与复制 SSH 命令、以及端口扫描开放 SSH 端口 -> 连接诊断与复制 SSH 命令。
#[tokio::test]
async fn saved_hosts_and_cross_tab_closed_loop_flows() {
    use kerminal_plugin_net_scanner::{lan::LanDevice, scanner::OpenPort};

    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let controller = Controller::new();
    let ctrl_for_server = controller.clone();
    let server_task =
        tokio::spawn(async move { serve(&ctrl_for_server, server_read, server_write).await });

    let mut client = RpcClient::new(client_stream);
    let _ = client
        .call_with_intercept(
            "initialize",
            json!({
                "protocol": 1,
                "host_api": "1.1.0",
                "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                "locale": "zh-CN",
                "theme": "dark",
                "data_dir": "/tmp/kerminal-test",
                "generation": 1
            }),
        )
        .await;
    client
        .send_frame(&json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }))
        .await;

    let sample_hosts = json!({
        "hosts": [
            {
                "id": "prod-gw",
                "name": "生产网关",
                "kind": "ssh",
                "group_id": "g-prod",
                "group_name": "生产",
                "host": "10.0.1.5",
                "port": 2222,
                "username": "ops"
            },
            {
                "id": "web-edge",
                "name": "边缘站点",
                "kind": "web",
                "host": "edge.example.com"
            },
            {
                "id": "local-shell",
                "name": "本地终端",
                "kind": "local"
            }
        ]
    });

    // 1. view.open 不阻塞，随后异步拉取 hosts.list 并推送 saved_host_options
    let id = format!("h:{}", client.next_id);
    client.next_id += 1;
    client
        .send_frame(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "view.open",
            "params": {
                "view": VIEW_ID,
                "instance": "inst-loop",
                "scope": { "kind": "window" }
            }
        }))
        .await;

    let mut got_open = false;
    let mut got_hosts_patch = Value::Null;
    for _ in 0..10 {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), client.read_frame())
            .await
            .expect("timed out waiting for open + hosts.list");
        if msg.get("id").and_then(Value::as_str) == Some(id.as_str()) {
            got_open = true;
        } else if msg.get("method").and_then(Value::as_str) == Some("hosts.list")
            && let Some(req_id) = msg.get("id").and_then(Value::as_str)
        {
            client
                .send_frame(&json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": sample_hosts,
                }))
                .await;
        } else if msg.get("method").and_then(Value::as_str) == Some("view.update")
            && msg["params"]["patch"].get("saved_host_options").is_some()
        {
            got_hosts_patch = msg["params"]["patch"].clone();
        }
        if got_open && !got_hosts_patch.is_null() {
            break;
        }
    }
    assert!(got_open);
    let opts = got_hosts_patch["saved_host_options"]
        .as_array()
        .expect("saved_host_options array");
    assert_eq!(opts.len(), 2);
    assert_eq!(opts[0]["label"], "生产网关 · 10.0.1.5 [生产]");
    assert_eq!(opts[0]["value"], "prod-gw");

    // 2. Tab 1 选择已保存主机自动填入 ports_host
    let (pick_ports_resp, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "ports-pick-saved-host",
                "data": { "ports_saved_host": "prod-gw" }
            }),
        )
        .await;
    assert_eq!(pick_ports_resp["result"]["patch"]["ports_host"], "10.0.1.5");

    // 3. Tab 3 选择已保存主机自动填入 diag_target / diag_port / diag_check_tls
    let (pick_diag_ssh, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "diag-pick-saved-host",
                "data": { "diag_saved_host": "prod-gw" }
            }),
        )
        .await;
    assert_eq!(pick_diag_ssh["result"]["patch"]["diag_target"], "10.0.1.5");
    assert_eq!(pick_diag_ssh["result"]["patch"]["diag_port"], "2222");
    assert_eq!(pick_diag_ssh["result"]["patch"]["diag_check_tls"], false);

    let (pick_diag_web, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "diag-pick-saved-host",
                "data": { "diag_saved_host": "web-edge" }
            }),
        )
        .await;
    assert_eq!(
        pick_diag_web["result"]["patch"]["diag_target"],
        "edge.example.com"
    );
    assert_eq!(pick_diag_web["result"]["patch"]["diag_port"], "");
    assert_eq!(pick_diag_web["result"]["patch"]["diag_check_tls"], true);

    // 4. Tab 2 局域网设备 -> 填入端口扫描 & 复制 SSH 命令
    {
        let mut lan = controller.lan.lock().await;
        lan.devices = vec![LanDevice {
            ip: "192.168.1.55".into(),
            mac: Some("AA:BB:CC:DD:EE:FF".into()),
            hostname: Some("devbox".into()),
            latency_ms: Some(2),
            open_ports: vec![22, 80],
        }];
    }
    let (lan_sel, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "lan-select-item",
                "item_key": "192.168.1.55",
                "data": {}
            }),
        )
        .await;
    assert_eq!(lan_sel["result"]["patch"]["lan_has_selection"], true);

    let (lan_to_ports, _, host_reqs) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "lan-send-to-ports",
                "data": {}
            }),
        )
        .await;
    assert_eq!(
        lan_to_ports["result"]["patch"]["ports_host"],
        "192.168.1.55"
    );
    assert!(host_reqs.iter().any(|r| r["method"] == "ui.notify"));

    let (_lan_ssh, _, host_reqs) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "lan-copy-ssh",
                "data": {}
            }),
        )
        .await;
    assert!(host_reqs.iter().any(|r| {
        r["method"] == "clipboard.write" && r["params"]["text"] == "ssh 192.168.1.55"
    }));
    assert!(host_reqs.iter().any(|r| r["method"] == "ui.notify"));

    // 5. Tab 1 开放 SSH 端口 -> 复制 SSH 命令 & 填入连接诊断
    {
        let mut ports = controller.ports.lock().await;
        ports.scanned_host = "10.0.1.5".into();
        ports.open_ports = vec![OpenPort {
            port: 2222,
            latency_ms: 4,
            service: "SSH".into(),
            banner: Some("SSH-2.0-OpenSSH_9.6".into()),
        }];
    }
    let (port_sel, _, _) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "ports-select-item",
                "item_key": "2222",
                "data": {}
            }),
        )
        .await;
    assert_eq!(port_sel["result"]["patch"]["ports_sel_is_ssh"], true);

    let (_port_ssh, _, host_reqs) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "ports-copy-ssh",
                "data": {}
            }),
        )
        .await;
    assert!(host_reqs.iter().any(|r| {
        r["method"] == "clipboard.write" && r["params"]["text"] == "ssh -p 2222 10.0.1.5"
    }));
    assert!(host_reqs.iter().any(|r| r["method"] == "ui.notify"));

    let (port_to_diag, _, host_reqs) = client
        .call_with_intercept(
            "view.action",
            json!({
                "instance": "inst-loop",
                "action": "ports-send-to-diag",
                "data": {}
            }),
        )
        .await;
    assert_eq!(port_to_diag["result"]["patch"]["diag_target"], "10.0.1.5");
    assert_eq!(port_to_diag["result"]["patch"]["diag_port"], "2222");
    assert_eq!(port_to_diag["result"]["patch"]["diag_check_tls"], false);
    assert!(host_reqs.iter().any(|r| r["method"] == "ui.notify"));

    let _ = client.call_with_intercept("shutdown", json!({})).await;
    assert!(server_task.await.unwrap().is_ok());
}
