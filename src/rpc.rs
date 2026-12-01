//! 视图 RPC 注册表：处理 `view.open` / `view.action` / `view.snapshot` / `view.close` 与流式更新广播。
//! @author kongweiguang

use std::{sync::Arc, time::Duration};

use kerminal_plugin_sdk::{Context, Error, Result};
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{CUSTOM_SUBNET_VALUE, PAGE_SIZE, VIEW_ID, VIEW_STATE_VERSION},
    controller::{
        Controller, clamp_page, lan_display_patch, lan_form_patch, ports_display_patch,
        with_cleared_error,
    },
    error::AppError,
    hosts::{build_ssh_command, is_ssh_port, parse_saved_hosts},
    l10n::{Key, Locale},
    port_spec::{format_endpoint, safe_browser_url},
};

/// 视图实例注册表，支持多窗口同时打开面板并共享实时扫描进度。
pub struct ViewRegistry {
    controller: Arc<Controller>,
    instances: Mutex<Vec<String>>,
    context: Mutex<Option<Context>>,
    /// 单消费者有序广播通道初始化守卫，确保全生命周期仅启动一个顺序消费任务。
    broadcaster_started: Mutex<bool>,
}

impl ViewRegistry {
    /// 创建视图注册表并把广播回调绑定到共享控制器。
    pub fn new(controller: Arc<Controller>) -> Arc<Self> {
        Arc::new(Self {
            controller,
            instances: Mutex::new(Vec::new()),
            context: Mutex::new(None),
            broadcaster_started: Mutex::new(false),
        })
    }

    /// 绑定控制器的有序流式广播器（仅初始化一次）：
    /// 所有后台补丁经由单一 FIFO `mpsc::UnboundedSender<Value>` 排队并由唯一任务顺序发送，
    /// 从根因上杜绝并发 `tokio::spawn` 导致进度补丁反超终态补丁。
    pub async fn attach_emitter(self: &Arc<Self>) {
        let mut started = self.broadcaster_started.lock().await;
        if *started {
            return;
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            while let Some(patch) = rx.recv().await {
                let Some(registry) = weak.upgrade() else {
                    break;
                };
                registry.broadcast_all(patch).await;
            }
        });
        self.controller
            .set_emitter(Arc::new(move |patch| {
                let _ = tx.send(patch);
            }))
            .await;
        *started = true;
    }

    /// `view.open`：校验视图 ID、登记实例、空闲时刷新活跃私网网卡、恢复非敏感草稿并返回完整初始数据。
    pub async fn open(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let instance = instance_id(&params)?;
        let view = params
            .get("view")
            .and_then(Value::as_str)
            .unwrap_or(VIEW_ID);
        if view != VIEW_ID {
            return Err(Error::new(-32602, "unknown view"));
        }
        if cancel.is_cancelled() {
            return Err(Error::new(-32002, "cancelled"));
        }

        *self.context.lock().await = Some(context.clone());
        {
            let mut instances = self.instances.lock().await;
            if !instances.iter().any(|existing| existing == &instance) {
                instances.push(instance.clone());
            }
        }
        self.attach_emitter().await;

        // 切换 Wi-Fi / 有线网卡后再打开面板时，立即同步最新私网网段（仅在未扫描时刷新，避免扰动进行中探测）。
        {
            let mut lan = self.controller.lan.lock().await;
            if !lan.scanning {
                lan.refresh_subnets();
            }
        }

        if let Some(state) = params.get("state") {
            self.controller.restore_state(state).await;
        }

        if cancel.is_cancelled() {
            let mut instances = self.instances.lock().await;
            instances.retain(|existing| existing != &instance);
            return Err(Error::new(-32002, "cancelled"));
        }

        let data = self.controller.full_view_data(Locale::detect()).await;

        // 异步拉取 Kerminal 已保存主机列表：不阻断面板打开，失败时静默降级为空列表。
        let fetch_ctx = context.clone();
        let fetch_ctrl = Arc::clone(&self.controller);
        tokio::spawn(async move {
            let fetch_cancel = CancellationToken::new();
            let res = tokio::time::timeout(
                Duration::from_secs(2),
                fetch_ctx.request("hosts.list", json!({}), fetch_cancel.clone()),
            )
            .await;
            if let Ok(Ok(value)) = res {
                let hosts = parse_saved_hosts(&value);
                let patch = fetch_ctrl.set_saved_hosts(hosts).await;
                fetch_ctrl.emit_patch(patch).await;
            }
        });

        Ok(json!({ "data": data }))
    }

    /// `view.action`：分派面板交互动作，返回差量补丁并在业务失败时同步内联 `$error`。
    pub async fn action(
        self: &Arc<Self>,
        context: &Context,
        params: Value,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let action = params
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(-32602, "missing action"))?;
        let payload = params.get("data").cloned().unwrap_or(Value::Null);
        let item_key = params
            .get("item_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let caller = instance_id(&params).ok();

        if cancel.is_cancelled() {
            return Err(Error::new(-32002, "cancelled"));
        }
        *self.context.lock().await = Some(context.clone());

        let locale = Locale::detect();
        let outcome = self
            .dispatch(context, action, item_key, &payload, locale, cancel)
            .await;

        match outcome {
            Ok((patch, should_broadcast)) => {
                if should_broadcast {
                    self.broadcast_except(context, caller.as_deref(), patch.clone())
                        .await;
                }
                Ok(json!({ "patch": patch }))
            }
            Err(ActionError::App(app_err)) => {
                let message = app_err.localized_message(locale);
                let rpc_err = app_err.to_rpc_error(locale);
                if let Some(caller_id) = caller.as_deref() {
                    let _ = context
                        .notify(
                            "view.update",
                            json!({
                                "instance": caller_id,
                                "patch": {
                                    "error": message,
                                    "show_error": true,
                                }
                            }),
                        )
                        .await;
                }
                Err(rpc_err)
            }
            Err(ActionError::Rpc(rpc_err)) => Err(rpc_err),
        }
    }

    /// `view.snapshot`：导出非敏感表单草稿供宿主持久化。
    pub async fn snapshot_state(&self) -> Result<Value> {
        let state = self.controller.persistable_state().await;
        Ok(json!({
            "state_version": VIEW_STATE_VERSION,
            "state": state,
        }))
    }

    /// `view.close`：注销视图实例并返回最新快照（后台扫描任务由用户停止或进程退出控制）。
    pub async fn close(&self, params: Value) -> Result<Value> {
        let instance = instance_id(&params)?;
        let mut instances = self.instances.lock().await;
        instances.retain(|existing| existing != &instance);
        self.snapshot_state().await
    }

    /// 动作分派核心：返回 `(patch, broadcast_to_other_windows)`。
    async fn dispatch(
        &self,
        context: &Context,
        action: &str,
        item_key: Option<&str>,
        payload: &Value,
        locale: Locale,
        cancel: CancellationToken,
    ) -> std::result::Result<(Value, bool), ActionError> {
        match action {
            // ---------- 公共：Kerminal 已保存主机 ----------
            "hosts-refresh" => {
                let hosts = match tokio::time::timeout(
                    Duration::from_secs(2),
                    context.request("hosts.list", json!({}), cancel.clone()),
                )
                .await
                {
                    Ok(Ok(value)) => parse_saved_hosts(&value),
                    _ => Vec::new(),
                };
                let count = hosts.len();
                let patch = with_cleared_error(self.controller.set_saved_hosts(hosts).await);
                let msg = locale
                    .text(Key::NotifyHostsRefreshed)
                    .replace("{count}", &count.to_string());
                notify_success(context, &msg, cancel).await;
                Ok((patch, true))
            }

            // ---------- Tab 1: 端口扫描 ----------
            "ports-pick-saved-host" => {
                let id = payload
                    .get("ports_saved_host")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or(ActionError::App(AppError::ItemNotFound))?;
                let host = self
                    .controller
                    .find_saved_host(id)
                    .await
                    .ok_or(ActionError::App(AppError::ItemNotFound))?;
                let mut ports = self.controller.ports.lock().await;
                ports.saved_host_id = host.id.clone();
                ports.host = host.host.clone();
                let patch = with_cleared_error(json!({
                    "ports_saved_host": ports.saved_host_id,
                    "ports_host": ports.host,
                }));
                Ok((patch, false))
            }
            "ports-select-preset" => {
                let preset = payload
                    .get("ports_preset")
                    .and_then(Value::as_str)
                    .unwrap_or("common");
                let mut ports = self.controller.ports.lock().await;
                if matches!(preset, "common" | "web" | "db" | "custom") {
                    ports.preset = preset.to_owned();
                }
                let patch = with_cleared_error(json!({
                    "ports_is_custom": ports.preset == "custom",
                }));
                Ok((patch, false))
            }
            "ports-start" => {
                let patch = self
                    .controller
                    .start_ports_scan(payload, locale)
                    .await
                    .map_err(ActionError::App)?;
                Ok((patch, true))
            }
            "ports-stop" => {
                let patch = self.controller.stop_ports_scan(locale).await;
                Ok((patch, true))
            }
            "ports-select-item" => {
                let key = item_key.ok_or(ActionError::App(AppError::ItemNotFound))?;
                let port: u16 = key
                    .parse()
                    .map_err(|_| ActionError::App(AppError::ItemNotFound))?;
                let mut ports = self.controller.ports.lock().await;
                if !ports.open_ports.iter().any(|p| p.port == port) {
                    return Err(ActionError::App(AppError::ItemNotFound));
                }
                ports.selected_port = Some(port);
                let patch = with_cleared_error(ports_display_patch(&ports, locale));
                Ok((patch, false))
            }
            "ports-copy-item" => {
                let key = item_key.ok_or(ActionError::App(AppError::ItemNotFound))?;
                let port: u16 = key
                    .parse()
                    .map_err(|_| ActionError::App(AppError::ItemNotFound))?;
                let endpoint = {
                    let ports = self.controller.ports.lock().await;
                    if !ports.open_ports.iter().any(|p| p.port == port) {
                        return Err(ActionError::App(AppError::ItemNotFound));
                    }
                    format_endpoint(&ports.scanned_host, port)
                };
                context
                    .request("clipboard.write", json!({ "text": endpoint }), cancel)
                    .await
                    .map_err(ActionError::Rpc)?;
                let mut ports = self.controller.ports.lock().await;
                ports.copied_key = key.to_owned();
                let patch = with_cleared_error(json!({
                    "ports_copied_key": ports.copied_key,
                }));
                Ok((patch, false))
            }
            "ports-open-browser" => {
                let url = {
                    let ports = self.controller.ports.lock().await;
                    let selected = ports
                        .selected_port
                        .and_then(|p| ports.open_ports.iter().find(|item| item.port == p))
                        .ok_or(ActionError::App(AppError::ItemNotFound))?;
                    safe_browser_url(
                        &ports.scanned_host,
                        selected.port,
                        selected.banner.as_deref(),
                    )
                    .ok_or(ActionError::App(AppError::UnsafeExternalUrl))?
                };
                context
                    .request("shell.openExternal", json!({ "url": url }), cancel)
                    .await
                    .map_err(ActionError::Rpc)?;
                Ok((with_cleared_error(json!({})), false))
            }
            "ports-copy-ssh" => {
                let cmd = {
                    let ports = self.controller.ports.lock().await;
                    let selected = ports
                        .selected_port
                        .and_then(|p| ports.open_ports.iter().find(|item| item.port == p))
                        .ok_or(ActionError::App(AppError::ItemNotFound))?;
                    if !is_ssh_port(selected.port, selected.banner.as_deref()) {
                        return Err(ActionError::App(AppError::ItemNotFound));
                    }
                    build_ssh_command(&ports.scanned_host, Some(selected.port))
                };
                context
                    .request("clipboard.write", json!({ "text": cmd }), cancel.clone())
                    .await
                    .map_err(ActionError::Rpc)?;
                let msg = locale.text(Key::NotifyCopiedSsh).replace("{cmd}", &cmd);
                notify_success(context, &msg, cancel).await;
                Ok((with_cleared_error(json!({})), false))
            }
            "ports-send-to-diag" => {
                let (host, port) = {
                    let ports = self.controller.ports.lock().await;
                    let selected = ports
                        .selected_port
                        .and_then(|p| ports.open_ports.iter().find(|item| item.port == p))
                        .ok_or(ActionError::App(AppError::ItemNotFound))?;
                    (ports.scanned_host.clone(), selected.port)
                };
                let check_tls = matches!(port, 443 | 8443);
                let patch = {
                    let mut diag = self.controller.diag.lock().await;
                    diag.saved_host_id.clear();
                    diag.target = host.clone();
                    diag.port_text = port.to_string();
                    diag.check_tls = check_tls;
                    with_cleared_error(json!({
                        "diag_saved_host": "",
                        "diag_target": diag.target,
                        "diag_port": diag.port_text,
                        "diag_check_tls": diag.check_tls,
                    }))
                };
                let endpoint = format_endpoint(&host, port);
                let msg = locale
                    .text(Key::NotifySentToDiag)
                    .replace("{endpoint}", &endpoint);
                notify_success(context, &msg, cancel).await;
                Ok((patch, true))
            }
            "ports-prev-page" => {
                let mut ports = self.controller.ports.lock().await;
                ports.page = ports.page.saturating_sub(1);
                let total = ports.open_ports.len();
                clamp_page(&mut ports.page, total);
                Ok((
                    with_cleared_error(ports_display_patch(&ports, locale)),
                    false,
                ))
            }
            "ports-next-page" => {
                let mut ports = self.controller.ports.lock().await;
                let max_page = ports.open_ports.len().div_ceil(PAGE_SIZE).saturating_sub(1);
                if ports.page < max_page {
                    ports.page += 1;
                }
                Ok((
                    with_cleared_error(ports_display_patch(&ports, locale)),
                    false,
                ))
            }

            // ---------- Tab 2: 局域网发现 ----------
            "lan-select-subnet" => {
                let selected = payload
                    .get("lan_selected_subnet")
                    .and_then(Value::as_str)
                    .unwrap_or(CUSTOM_SUBNET_VALUE);
                let mut lan = self.controller.lan.lock().await;
                lan.selected_subnet = selected.to_owned();
                let patch = with_cleared_error(json!({
                    "lan_is_custom": lan.selected_subnet == CUSTOM_SUBNET_VALUE,
                }));
                Ok((patch, false))
            }
            "lan-refresh-ifaces" => {
                let mut lan = self.controller.lan.lock().await;
                lan.refresh_subnets();
                let patch = with_cleared_error(lan_form_patch(&lan, locale));
                Ok((patch, true))
            }
            "lan-start" => {
                let patch = self
                    .controller
                    .start_lan_scan(payload, locale)
                    .await
                    .map_err(ActionError::App)?;
                Ok((patch, true))
            }
            "lan-stop" => {
                let patch = self.controller.stop_lan_scan(locale).await;
                Ok((patch, true))
            }
            "lan-select-item" => {
                let ip = item_key.ok_or(ActionError::App(AppError::ItemNotFound))?;
                let mut lan = self.controller.lan.lock().await;
                if !lan.devices.iter().any(|d| d.ip == ip) {
                    return Err(ActionError::App(AppError::ItemNotFound));
                }
                lan.selected_ip = Some(ip.to_owned());
                let patch = with_cleared_error(lan_display_patch(&lan, locale));
                Ok((patch, false))
            }
            "lan-copy-item" => {
                let ip = item_key.ok_or(ActionError::App(AppError::ItemNotFound))?;
                {
                    let lan = self.controller.lan.lock().await;
                    if !lan.devices.iter().any(|d| d.ip == ip) {
                        return Err(ActionError::App(AppError::ItemNotFound));
                    }
                }
                context
                    .request("clipboard.write", json!({ "text": ip }), cancel)
                    .await
                    .map_err(ActionError::Rpc)?;
                let mut lan = self.controller.lan.lock().await;
                lan.copied_ip = ip.to_owned();
                let patch = with_cleared_error(json!({
                    "lan_copied_ip": lan.copied_ip,
                }));
                Ok((patch, false))
            }
            "lan-send-to-ports" => {
                let ip = {
                    let lan = self.controller.lan.lock().await;
                    lan.selected_ip
                        .as_deref()
                        .filter(|sel| lan.devices.iter().any(|d| d.ip == *sel))
                        .map(str::to_owned)
                        .ok_or(ActionError::App(AppError::ItemNotFound))?
                };
                let patch = {
                    let mut ports = self.controller.ports.lock().await;
                    ports.saved_host_id.clear();
                    ports.host = ip.clone();
                    with_cleared_error(json!({
                        "ports_saved_host": "",
                        "ports_host": ports.host,
                    }))
                };
                let msg = locale.text(Key::NotifySentToPorts).replace("{ip}", &ip);
                notify_success(context, &msg, cancel).await;
                Ok((patch, true))
            }
            "lan-copy-ssh" => {
                let ip = {
                    let lan = self.controller.lan.lock().await;
                    lan.selected_ip
                        .as_deref()
                        .filter(|sel| lan.devices.iter().any(|d| d.ip == *sel))
                        .map(str::to_owned)
                        .ok_or(ActionError::App(AppError::ItemNotFound))?
                };
                let cmd = build_ssh_command(&ip, None);
                context
                    .request("clipboard.write", json!({ "text": cmd }), cancel.clone())
                    .await
                    .map_err(ActionError::Rpc)?;
                let msg = locale.text(Key::NotifyCopiedSsh).replace("{cmd}", &cmd);
                notify_success(context, &msg, cancel).await;
                Ok((with_cleared_error(json!({})), false))
            }
            "lan-prev-page" => {
                let mut lan = self.controller.lan.lock().await;
                lan.page = lan.page.saturating_sub(1);
                let total = lan.devices.len();
                clamp_page(&mut lan.page, total);
                Ok((with_cleared_error(lan_display_patch(&lan, locale)), false))
            }
            "lan-next-page" => {
                let mut lan = self.controller.lan.lock().await;
                let max_page = lan.devices.len().div_ceil(PAGE_SIZE).saturating_sub(1);
                if lan.page < max_page {
                    lan.page += 1;
                }
                Ok((with_cleared_error(lan_display_patch(&lan, locale)), false))
            }

            // ---------- Tab 3: 连接与证书 ----------
            "diag-pick-saved-host" => {
                let id = payload
                    .get("diag_saved_host")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or(ActionError::App(AppError::ItemNotFound))?;
                let host = self
                    .controller
                    .find_saved_host(id)
                    .await
                    .ok_or(ActionError::App(AppError::ItemNotFound))?;
                let port_text = host.port.map(|p| p.to_string()).unwrap_or_default();
                let check_tls = matches!(host.port, None | Some(443 | 8443));
                let mut diag = self.controller.diag.lock().await;
                diag.saved_host_id = host.id.clone();
                diag.target = host.host.clone();
                diag.port_text = port_text;
                diag.check_tls = check_tls;
                let patch = with_cleared_error(json!({
                    "diag_saved_host": diag.saved_host_id,
                    "diag_target": diag.target,
                    "diag_port": diag.port_text,
                    "diag_check_tls": diag.check_tls,
                }));
                Ok((patch, false))
            }
            "diag-run" => {
                let patch = self
                    .controller
                    .start_diagnose(payload, locale)
                    .await
                    .map_err(ActionError::App)?;
                Ok((patch, true))
            }
            "diag-stop" => {
                let patch = self.controller.stop_diagnose(locale).await;
                Ok((patch, true))
            }

            other => Err(ActionError::Rpc(Error::new(
                -32602,
                format!("unknown action: {other}"),
            ))),
        }
    }

    /// 向除调用方以外的全部已打开窗口广播增量补丁。
    async fn broadcast_except(&self, context: &Context, skip: Option<&str>, patch: Value) {
        let instances = self.instances.lock().await.clone();
        for instance in instances {
            if skip == Some(instance.as_str()) {
                continue;
            }
            let _ = context
                .notify(
                    "view.update",
                    json!({ "instance": instance, "patch": patch }),
                )
                .await;
        }
    }

    /// 供后台扫描流式推送调用，向全部已打开窗口发送增量补丁。
    async fn broadcast_all(&self, patch: Value) {
        let Some(context) = self.context.lock().await.clone() else {
            return;
        };
        let instances = self.instances.lock().await.clone();
        for instance in instances {
            let _ = context
                .notify(
                    "view.update",
                    json!({ "instance": instance, "patch": patch }),
                )
                .await;
        }
    }
}

/// 尽力通过宿主 `ui.notify` 弹出成功提示；宿主不支持或超时时静默忽略，不阻断主动作。
async fn notify_success(context: &Context, message: &str, cancel: CancellationToken) {
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        context.request(
            "ui.notify",
            json!({ "level": "success", "message": message }),
            cancel,
        ),
    )
    .await;
}

/// 区分插件业务错误与底层协议/宿主错误。
enum ActionError {
    App(AppError),
    Rpc(Error),
}

/// 校验并提取视图实例 ID。
fn instance_id(params: &Value) -> Result<String> {
    params
        .get("instance")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.len() <= 256)
        .map(str::to_owned)
        .ok_or_else(|| Error::new(-32602, "missing instance"))
}
