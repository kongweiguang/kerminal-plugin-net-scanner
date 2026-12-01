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
    assert_eq!(host_reqs.len(), 1);
    assert_eq!(host_reqs[0]["method"], "clipboard.write");
    assert_eq!(
        host_reqs[0]["params"]["text"],
        format!("127.0.0.1:{open_port}")
    );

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
    assert_eq!(host_reqs.len(), 1);
    assert_eq!(host_reqs[0]["method"], "shell.openExternal");
    assert_eq!(
        host_reqs[0]["params"]["url"],
        format!("http://127.0.0.1:{open_port}")
    );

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

    // 7b. 网络诊断视图动作验证
    let (diag_view_resp, _, _) = client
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
    assert_eq!(diag_view_resp["result"]["patch"]["diag_has_result"], true);
    assert_eq!(diag_view_resp["result"]["patch"]["diag_ipv4"], "127.0.0.1");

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
