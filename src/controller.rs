//! 插件核心运行态控制器：管理端口扫描、局域网发现、网络诊断任务与视图投影。
//! @author kongweiguang

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{
        CUSTOM_SUBNET_VALUE, DEFAULT_LAN_TIMEOUT_MS, DEFAULT_PORT_TIMEOUT_MS, PAGE_SIZE,
        SHUTDOWN_GRACE_PERIOD, STREAM_THROTTLE_INTERVAL,
    },
    diag::{DiagnoseReport, TlsCertStatus, diagnose_host},
    error::AppError,
    l10n::{Key, Locale},
    lan::{
        LanDevice, LanScanProgress, LocalSubnet, PrivateCidr, detect_private_subnets, scan_lan,
        validate_lan_timeout,
    },
    port_spec::{PortPreset, format_endpoint, normalize_host, parse_port_spec, safe_browser_url},
    scanner::{OpenPort, PortScanProgress, scan_ports, validate_port_timeout},
    targets::{build_recent_target_options, is_ssh_port, record_recent_host},
};

/// 用于向所有已打开视图实例按 FIFO 顺序推送增量补丁的广播回调类型。
pub type PatchEmitter = Arc<dyn Fn(Value) + Send + Sync>;

/// 正在运行的后台任务句柄与取消令牌。
struct RunningTask {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

/// 端口扫描页签内存状态。
pub struct PortsState {
    /// 单调递增运行代次，用于丢弃任何迟到或已被停止/替换的后台任务补丁。
    pub run_id: u64,
    pub recent_target: String,
    pub host: String,
    pub preset: String,
    pub expr: String,
    pub timeout_ms: u64,
    pub probe_banner: bool,
    pub scanning: bool,
    pub completed: usize,
    pub total: usize,
    pub elapsed_ms: Option<u64>,
    pub cancelled: bool,
    pub scanned_host: String,
    pub open_ports: Vec<OpenPort>,
    pub page: usize,
    pub selected_port: Option<u16>,
    pub copied_key: String,
}

impl Default for PortsState {
    fn default() -> Self {
        Self {
            run_id: 0,
            recent_target: String::new(),
            host: "127.0.0.1".to_owned(),
            preset: "common".to_owned(),
            expr: "22,80,443,8080".to_owned(),
            timeout_ms: DEFAULT_PORT_TIMEOUT_MS,
            probe_banner: true,
            scanning: false,
            completed: 0,
            total: 0,
            elapsed_ms: None,
            cancelled: false,
            scanned_host: String::new(),
            open_ports: Vec::new(),
            page: 0,
            selected_port: None,
            copied_key: String::new(),
        }
    }
}

/// 局域网发现页签内存状态。
pub struct LanState {
    /// 单调递增运行代次，防止旧探测任务覆盖最新结果或停止态。
    pub run_id: u64,
    pub subnets: Vec<LocalSubnet>,
    pub selected_subnet: String,
    pub custom_cidr: String,
    pub timeout_ms: u64,
    pub scanning: bool,
    pub completed: usize,
    pub total: usize,
    pub elapsed_ms: Option<u64>,
    pub cancelled: bool,
    pub scanned_cidr: String,
    pub devices: Vec<LanDevice>,
    pub page: usize,
    pub selected_ip: Option<String>,
    pub copied_ip: String,
}

impl LanState {
    /// 初始化时自动探测本机私网网段；无活跃私网网卡时自动切到自定义 CIDR 模式。
    fn new_detected() -> Self {
        let subnets = detect_private_subnets();
        let selected_subnet = subnets
            .first()
            .map(|s| s.cidr.clone())
            .unwrap_or_else(|| CUSTOM_SUBNET_VALUE.to_owned());
        let custom_cidr = subnets
            .first()
            .map(|s| s.cidr.clone())
            .unwrap_or_else(|| "192.168.1.0/24".to_owned());
        Self {
            run_id: 0,
            subnets,
            selected_subnet,
            custom_cidr,
            timeout_ms: DEFAULT_LAN_TIMEOUT_MS,
            scanning: false,
            completed: 0,
            total: 0,
            elapsed_ms: None,
            cancelled: false,
            scanned_cidr: String::new(),
            devices: Vec::new(),
            page: 0,
            selected_ip: None,
            copied_ip: String::new(),
        }
    }

    /// 刷新活跃私网网卡列表，尽量保留用户已选网段或自定义模式。
    pub fn refresh_subnets(&mut self) {
        self.subnets = detect_private_subnets();
        if self.selected_subnet == CUSTOM_SUBNET_VALUE {
            return;
        }
        let still_present = self
            .subnets
            .iter()
            .any(|subnet| subnet.cidr == self.selected_subnet);
        if !still_present {
            self.selected_subnet = self
                .subnets
                .first()
                .map(|s| s.cidr.clone())
                .unwrap_or_else(|| CUSTOM_SUBNET_VALUE.to_owned());
        }
    }
}

/// 网络诊断页签内存状态。
pub struct DiagState {
    /// 单调递增运行代次，防止取消或重跑后旧诊断结果覆盖当前状态。
    pub run_id: u64,
    pub recent_target: String,
    pub target: String,
    pub port_text: String,
    pub check_tls: bool,
    pub running: bool,
    pub report: Option<DiagnoseReport>,
}

impl Default for DiagState {
    fn default() -> Self {
        Self {
            run_id: 0,
            recent_target: String::new(),
            target: String::new(),
            port_text: String::new(),
            check_tls: true,
            running: false,
            report: None,
        }
    }
}

/// 全局共享控制器，负责状态同步、后台任务生命周期与优雅退出回收。
pub struct Controller {
    pub recent_hosts: Mutex<Vec<String>>,
    pub ports: Mutex<PortsState>,
    pub lan: Mutex<LanState>,
    pub diag: Mutex<DiagState>,
    ports_task: Mutex<Option<RunningTask>>,
    lan_task: Mutex<Option<RunningTask>>,
    diag_task: Mutex<Option<RunningTask>>,
    emitter: Mutex<Option<PatchEmitter>>,
}

impl Controller {
    /// 创建共享控制器并完成首次本地私网网段探测。
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            recent_hosts: Mutex::new(Vec::new()),
            ports: Mutex::new(PortsState::default()),
            lan: Mutex::new(LanState::new_detected()),
            diag: Mutex::new(DiagState::default()),
            ports_task: Mutex::new(None),
            lan_task: Mutex::new(None),
            diag_task: Mutex::new(None),
            emitter: Mutex::new(None),
        })
    }

    /// 绑定视图广播回调，供后台流式扫描推送节流后的增量 `view.update`。
    pub async fn set_emitter(&self, emitter: PatchEmitter) {
        *self.emitter.lock().await = Some(emitter);
    }

    /// 通过已注册广播器发出异步补丁。
    async fn emit(&self, patch: Value) {
        if let Some(emitter) = self.emitter.lock().await.clone() {
            emitter(patch);
        }
    }

    /// 汇总本会话的局域网已发现设备与最近扫描/诊断目标，生成可搜索下拉选项补丁。
    pub async fn recent_targets_patch(&self, locale: Locale) -> Value {
        let devices = self.lan.lock().await.devices.clone();
        let recent = self.recent_hosts.lock().await.clone();
        let options = build_recent_target_options(&devices, &recent, locale);
        let has_recent = !options.is_empty();
        json!({
            "has_recent_targets": has_recent,
            "recent_target_options": options,
        })
    }

    /// 记录一次最近扫描或诊断过的目标，并返回同步后的下拉选项补丁。
    pub async fn record_recent_target(&self, host: &str, locale: Locale) -> Value {
        {
            let mut recent = self.recent_hosts.lock().await;
            record_recent_host(&mut recent, host);
        }
        self.recent_targets_patch(locale).await
    }

    /// 生成打开视图时的完整初始数据对象（覆盖 `panel.json` 中声明的所有字段）。
    pub async fn full_view_data(&self, locale: Locale) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("error".into(), Value::Null);
        map.insert("show_error".into(), Value::Bool(false));
        merge_object(&mut map, self.recent_targets_patch(locale).await);

        let ports = self.ports.lock().await;
        map.insert(
            "ports_recent_target".into(),
            Value::String(ports.recent_target.clone()),
        );
        merge_object(&mut map, ports_form_patch(&ports));
        merge_object(&mut map, ports_display_patch(&ports, locale));
        drop(ports);

        let lan = self.lan.lock().await;
        merge_object(&mut map, lan_form_patch(&lan, locale));
        merge_object(&mut map, lan_display_patch(&lan, locale));
        drop(lan);

        let diag = self.diag.lock().await;
        map.insert(
            "diag_recent_target".into(),
            Value::String(diag.recent_target.clone()),
        );
        merge_object(&mut map, diag_form_patch(&diag));
        merge_object(&mut map, diag_display_patch(&diag, locale));

        Value::Object(map)
    }

    /// 返回可持久化的非敏感表单草稿状态（用于 `view.snapshot` 与 `view.close`）。
    pub async fn persistable_state(&self) -> Value {
        let ports = self.ports.lock().await;
        let lan = self.lan.lock().await;
        let diag = self.diag.lock().await;
        json!({
            "ports_host": ports.host,
            "ports_preset": ports.preset,
            "ports_expr": ports.expr,
            "ports_timeout_ms": ports.timeout_ms.to_string(),
            "ports_probe_banner": ports.probe_banner,
            "lan_selected_subnet": lan.selected_subnet,
            "lan_custom_cidr": lan.custom_cidr,
            "lan_timeout_ms": lan.timeout_ms.to_string(),
            "diag_target": diag.target,
            "diag_port": diag.port_text,
            "diag_check_tls": diag.check_tls,
        })
    }

    /// 打开视图时从宿主持久化快照恢复非敏感表单草稿。
    pub async fn restore_state(&self, state: &Value) {
        let Some(obj) = state.as_object() else {
            return;
        };
        {
            let mut ports = self.ports.lock().await;
            if let Some(v) = obj.get("ports_host").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                ports.host = v.to_owned();
            }
            if let Some(v) = obj.get("ports_preset").and_then(Value::as_str)
                && matches!(v, "common" | "web" | "db" | "custom")
            {
                ports.preset = v.to_owned();
            }
            if let Some(v) = obj.get("ports_expr").and_then(Value::as_str) {
                ports.expr = v.to_owned();
            }
            if let Some(ms) = parse_u64_field(obj.get("ports_timeout_ms"))
                && validate_port_timeout(ms).is_ok()
            {
                ports.timeout_ms = ms;
            }
            if let Some(b) = obj.get("ports_probe_banner").and_then(Value::as_bool) {
                ports.probe_banner = b;
            }
        }
        {
            let mut lan = self.lan.lock().await;
            if let Some(v) = obj.get("lan_custom_cidr").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                lan.custom_cidr = v.to_owned();
            }
            if let Some(v) = obj.get("lan_selected_subnet").and_then(Value::as_str)
                && (v == CUSTOM_SUBNET_VALUE || lan.subnets.iter().any(|s| s.cidr == v))
            {
                lan.selected_subnet = v.to_owned();
            }
            if let Some(ms) = parse_u64_field(obj.get("lan_timeout_ms"))
                && validate_lan_timeout(ms).is_ok()
            {
                lan.timeout_ms = ms;
            }
        }
        {
            let mut diag = self.diag.lock().await;
            if let Some(v) = obj.get("diag_target").and_then(Value::as_str) {
                diag.target = v.to_owned();
            }
            if let Some(v) = obj.get("diag_port").and_then(Value::as_str) {
                diag.port_text = v.to_owned();
            }
            if let Some(b) = obj.get("diag_check_tls").and_then(Value::as_bool) {
                diag.check_tls = b;
            }
        }
    }

    /// 启动后台端口扫描任务并通过节流补丁实时刷新进度与结果。
    pub async fn start_ports_scan(
        self: &Arc<Self>,
        payload: &Value,
        locale: Locale,
    ) -> Result<Value, AppError> {
        let mut ports = self.ports.lock().await;
        if ports.scanning {
            return Err(AppError::ScanAlreadyRunning);
        }

        if let Some(host) = payload.get("ports_host").and_then(Value::as_str) {
            ports.host = host.trim().to_owned();
        }
        if let Some(preset) = payload.get("ports_preset").and_then(Value::as_str)
            && matches!(preset, "common" | "web" | "db" | "custom")
        {
            ports.preset = preset.to_owned();
        }
        if let Some(expr) = payload.get("ports_expr").and_then(Value::as_str) {
            ports.expr = expr.trim().to_owned();
        }
        if let Some(ms) = parse_u64_field(payload.get("ports_timeout_ms")) {
            ports.timeout_ms = ms;
        }
        if let Some(probe) = payload.get("ports_probe_banner").and_then(Value::as_bool) {
            ports.probe_banner = probe;
        }

        let host = normalize_host(&ports.host)?;
        let timeout = validate_port_timeout(ports.timeout_ms)?;
        let port_list = if ports.preset == "custom" {
            parse_port_spec(&ports.expr)?
        } else {
            PortPreset::parse(&ports.preset)
                .unwrap_or(PortPreset::Common)
                .ports()
        };
        let probe_banner = ports.probe_banner;

        ports.run_id = ports.run_id.wrapping_add(1);
        let expected_run_id = ports.run_id;
        ports.scanning = true;
        ports.completed = 0;
        ports.total = port_list.len();
        ports.elapsed_ms = None;
        ports.cancelled = false;
        ports.scanned_host = host.clone();
        ports.open_ports.clear();
        ports.page = 0;
        ports.selected_port = None;
        ports.copied_key.clear();

        let mut initial_patch = with_cleared_error(ports_display_patch(&ports, locale));
        drop(ports);
        let recent_patch = self.record_recent_target(&host, locale).await;
        if let Some(obj) = initial_patch.as_object_mut() {
            merge_object(obj, recent_patch);
        }

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let controller = Arc::clone(self);
        let handle = tokio::spawn(async move {
            // 使用单消费者 FIFO 通道顺序消费进度，保证全部进度补丁在终态补丁之前发出，
            // 绝不会出现乱序 `ports_scanning: true` 覆盖终态或停止态。
            let (prog_tx, mut prog_rx) = mpsc::unbounded_channel::<PortScanProgress>();
            let scan_handle = tokio::spawn(async move {
                scan_ports(
                    &host,
                    port_list,
                    timeout,
                    probe_banner,
                    task_cancel,
                    move |progress| {
                        let _ = prog_tx.send(progress);
                    },
                )
                .await
            });

            let mut last_emit = Instant::now()
                .checked_sub(STREAM_THROTTLE_INTERVAL)
                .unwrap_or_else(Instant::now);

            while let Some(progress) = prog_rx.recv().await {
                let patch = {
                    let mut st = controller.ports.lock().await;
                    if st.run_id != expected_run_id || !st.scanning {
                        continue;
                    }
                    if progress.completed > st.completed {
                        st.completed = progress.completed;
                    }
                    let discovered = progress.discovered.is_some();
                    if let Some(open) = progress.discovered
                        && !st.open_ports.iter().any(|p| p.port == open.port)
                    {
                        st.open_ports.push(open);
                        st.open_ports.sort_by_key(|p| p.port);
                    }
                    if discovered || last_emit.elapsed() >= STREAM_THROTTLE_INTERVAL {
                        last_emit = Instant::now();
                        Some(ports_display_patch(&st, locale))
                    } else {
                        None
                    }
                };
                if let Some(patch) = patch {
                    controller.emit(patch).await;
                }
            }

            let Ok(result) = scan_handle.await else {
                return;
            };

            let final_patch = {
                let mut st = controller.ports.lock().await;
                if st.run_id != expected_run_id {
                    return;
                }
                match result {
                    Ok(report) => {
                        st.scanning = false;
                        st.completed = report.completed_ports;
                        st.total = report.scanned_ports;
                        st.elapsed_ms = Some(report.elapsed_ms);
                        st.cancelled = report.cancelled;
                        st.open_ports = report.open_ports;
                        let total = st.open_ports.len();
                        clamp_page(&mut st.page, total);
                        with_cleared_error(ports_display_patch(&st, locale))
                    }
                    Err(err) => {
                        st.scanning = false;
                        st.cancelled = err == AppError::Cancelled;
                        let mut patch = ports_display_patch(&st, locale);
                        if err != AppError::Cancelled
                            && let Some(obj) = patch.as_object_mut()
                        {
                            obj.insert(
                                "error".into(),
                                Value::String(err.localized_message(locale)),
                            );
                            obj.insert("show_error".into(), Value::Bool(true));
                        }
                        patch
                    }
                }
            };
            controller.emit(final_patch).await;
        });

        let prev = self
            .ports_task
            .lock()
            .await
            .replace(RunningTask { cancel, handle });
        if let Some(old) = prev {
            old.cancel.cancel();
            let _ = old.handle.await;
        }
        Ok(initial_patch)
    }

    /// 停止正在运行的端口扫描任务：先递增 `run_id` 使在途补丁失效，再取消并回收后台任务。
    pub async fn stop_ports_scan(&self, locale: Locale) -> Value {
        {
            let mut ports = self.ports.lock().await;
            ports.run_id = ports.run_id.wrapping_add(1);
            ports.scanning = false;
            ports.cancelled = true;
        }
        if let Some(task) = self.ports_task.lock().await.take() {
            task.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_millis(800), task.handle).await;
        }
        let ports = self.ports.lock().await;
        with_cleared_error(ports_display_patch(&ports, locale))
    }

    /// 启动后台局域网发现任务，强制校验私网/链路本地且 `<= 1024` 主机上限。
    pub async fn start_lan_scan(
        self: &Arc<Self>,
        payload: &Value,
        locale: Locale,
    ) -> Result<Value, AppError> {
        let mut lan = self.lan.lock().await;
        if lan.scanning {
            return Err(AppError::ScanAlreadyRunning);
        }

        if let Some(selected) = payload.get("lan_selected_subnet").and_then(Value::as_str)
            && !selected.trim().is_empty()
        {
            lan.selected_subnet = selected.trim().to_owned();
        }
        if let Some(custom) = payload.get("lan_custom_cidr").and_then(Value::as_str) {
            lan.custom_cidr = custom.trim().to_owned();
        }
        if let Some(ms) = parse_u64_field(payload.get("lan_timeout_ms")) {
            lan.timeout_ms = ms;
        }

        let raw_cidr = if lan.selected_subnet == CUSTOM_SUBNET_VALUE {
            lan.custom_cidr.clone()
        } else if !lan.selected_subnet.is_empty() {
            lan.selected_subnet.clone()
        } else if let Some(first) = lan.subnets.first() {
            first.cidr.clone()
        } else {
            return Err(AppError::NoPrivateInterface);
        };

        let cidr = PrivateCidr::parse_safe(&raw_cidr)?;
        let timeout = validate_lan_timeout(lan.timeout_ms)?;
        let total_hosts = cidr.host_ips().len();

        lan.run_id = lan.run_id.wrapping_add(1);
        let expected_run_id = lan.run_id;
        lan.scanning = true;
        lan.completed = 0;
        lan.total = total_hosts;
        lan.elapsed_ms = None;
        lan.cancelled = false;
        lan.scanned_cidr = cidr.canonical_string();
        lan.devices.clear();
        lan.page = 0;
        lan.selected_ip = None;
        lan.copied_ip.clear();

        let initial_patch = with_cleared_error(lan_display_patch(&lan, locale));
        drop(lan);

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let controller = Arc::clone(self);
        let handle = tokio::spawn(async move {
            // 与端口扫描一致，经由单消费者 FIFO 通道顺序处理进度，杜绝乱序回写 `lan_scanning: true`。
            let (prog_tx, mut prog_rx) = mpsc::unbounded_channel::<LanScanProgress>();
            let scan_handle = tokio::spawn(async move {
                scan_lan(cidr, timeout, task_cancel, move |progress| {
                    let _ = prog_tx.send(progress);
                })
                .await
            });

            let mut last_emit = Instant::now()
                .checked_sub(STREAM_THROTTLE_INTERVAL)
                .unwrap_or_else(Instant::now);

            while let Some(progress) = prog_rx.recv().await {
                let patch = {
                    let mut st = controller.lan.lock().await;
                    if st.run_id != expected_run_id || !st.scanning {
                        continue;
                    }
                    if progress.completed > st.completed {
                        st.completed = progress.completed;
                    }
                    let discovered = progress.discovered.is_some();
                    if let Some(dev) = progress.discovered
                        && !st.devices.iter().any(|d| d.ip == dev.ip)
                    {
                        st.devices.push(dev);
                        st.devices.sort_by_key(|d| {
                            d.ip.parse::<std::net::Ipv4Addr>()
                                .map(u32::from)
                                .unwrap_or(u32::MAX)
                        });
                    }
                    if discovered || last_emit.elapsed() >= STREAM_THROTTLE_INTERVAL {
                        last_emit = Instant::now();
                        Some(lan_display_patch(&st, locale))
                    } else {
                        None
                    }
                };
                if let Some(patch) = patch {
                    controller.emit(patch).await;
                }
            }

            let Ok(result) = scan_handle.await else {
                return;
            };

            let mut final_patch = {
                let mut st = controller.lan.lock().await;
                if st.run_id != expected_run_id {
                    return;
                }
                match result {
                    Ok(report) => {
                        st.scanning = false;
                        st.completed = report.completed_hosts;
                        st.total = report.scanned_hosts;
                        st.elapsed_ms = Some(report.elapsed_ms);
                        st.cancelled = report.cancelled;
                        st.devices = report.devices;
                        let total = st.devices.len();
                        clamp_page(&mut st.page, total);
                        with_cleared_error(lan_display_patch(&st, locale))
                    }
                    Err(err) => {
                        st.scanning = false;
                        st.cancelled = err == AppError::Cancelled;
                        let mut patch = lan_display_patch(&st, locale);
                        if err != AppError::Cancelled
                            && let Some(obj) = patch.as_object_mut()
                        {
                            obj.insert(
                                "error".into(),
                                Value::String(err.localized_message(locale)),
                            );
                            obj.insert("show_error".into(), Value::Bool(true));
                        }
                        patch
                    }
                }
            };
            let recent_patch = controller.recent_targets_patch(locale).await;
            if let Some(obj) = final_patch.as_object_mut() {
                merge_object(obj, recent_patch);
            }
            controller.emit(final_patch).await;
        });

        let prev = self
            .lan_task
            .lock()
            .await
            .replace(RunningTask { cancel, handle });
        if let Some(old) = prev {
            old.cancel.cancel();
            let _ = old.handle.await;
        }
        Ok(initial_patch)
    }

    /// 停止正在运行的局域网发现任务：先递增 `run_id` 使在途补丁失效，再取消并回收后台任务。
    pub async fn stop_lan_scan(&self, locale: Locale) -> Value {
        {
            let mut lan = self.lan.lock().await;
            lan.run_id = lan.run_id.wrapping_add(1);
            lan.scanning = false;
            lan.cancelled = true;
        }
        if let Some(task) = self.lan_task.lock().await.take() {
            task.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_millis(800), task.handle).await;
        }
        let lan = self.lan.lock().await;
        with_cleared_error(lan_display_patch(&lan, locale))
    }

    /// 启动后台主机诊断任务，立即返回 `diag_running: true` 使停止按钮可见，完成后经有序广播通道回写结果。
    pub async fn start_diagnose(
        self: &Arc<Self>,
        payload: &Value,
        locale: Locale,
    ) -> Result<Value, AppError> {
        let (target, parsed_host, port_override, check_tls, expected_run_id, mut initial_patch) = {
            let mut diag = self.diag.lock().await;
            if diag.running {
                return Err(AppError::ScanAlreadyRunning);
            }
            if let Some(t) = payload.get("diag_target").and_then(Value::as_str) {
                diag.target = t.trim().to_owned();
            }
            if let Some(p) = payload.get("diag_port").and_then(Value::as_str) {
                diag.port_text = p.trim().to_owned();
            }
            if let Some(c) = payload.get("diag_check_tls").and_then(Value::as_bool) {
                diag.check_tls = c;
            }
            if diag.target.trim().is_empty() {
                return Err(AppError::InvalidTarget);
            }
            let port_override = if diag.port_text.trim().is_empty() {
                None
            } else {
                let port: u16 = diag
                    .port_text
                    .trim()
                    .parse()
                    .map_err(|_| AppError::InvalidPortNumber)?;
                if port == 0 {
                    return Err(AppError::InvalidPortNumber);
                }
                Some(port)
            };
            // 先预校验目标，避免无效目标进入 running 状态闪烁。
            let parsed = crate::diag::parse_diagnose_target(
                &diag.target,
                port_override,
                Some(diag.check_tls),
            )?;
            diag.run_id = diag.run_id.wrapping_add(1);
            let run_id = diag.run_id;
            diag.running = true;
            let patch = with_cleared_error(diag_display_patch(&diag, locale));
            (
                diag.target.clone(),
                parsed.host,
                port_override,
                diag.check_tls,
                run_id,
                patch,
            )
        };
        let recent_patch = self.record_recent_target(&parsed_host, locale).await;
        if let Some(obj) = initial_patch.as_object_mut() {
            merge_object(obj, recent_patch);
        }

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let controller = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let result = diagnose_host(&target, port_override, Some(check_tls), task_cancel).await;
            let final_patch = {
                let mut diag = controller.diag.lock().await;
                if diag.run_id != expected_run_id {
                    return;
                }
                diag.running = false;
                match result {
                    Ok(report) => {
                        diag.report = Some(report);
                        with_cleared_error(diag_display_patch(&diag, locale))
                    }
                    Err(err) => {
                        let mut patch = diag_display_patch(&diag, locale);
                        if err != AppError::Cancelled
                            && let Some(obj) = patch.as_object_mut()
                        {
                            obj.insert(
                                "error".into(),
                                Value::String(err.localized_message(locale)),
                            );
                            obj.insert("show_error".into(), Value::Bool(true));
                        }
                        patch
                    }
                }
            };
            controller.emit(final_patch).await;
        });

        let prev = self
            .diag_task
            .lock()
            .await
            .replace(RunningTask { cancel, handle });
        if let Some(old) = prev {
            old.cancel.cancel();
            let _ = old.handle.await;
        }
        Ok(initial_patch)
    }

    /// 停止正在运行的网络诊断任务：递增 `run_id`、取消后台探测并清除忙碌状态。
    pub async fn stop_diagnose(&self, locale: Locale) -> Value {
        {
            let mut diag = self.diag.lock().await;
            diag.run_id = diag.run_id.wrapping_add(1);
            diag.running = false;
        }
        if let Some(task) = self.diag_task.lock().await.take() {
            task.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_millis(800), task.handle).await;
        }
        let diag = self.diag.lock().await;
        with_cleared_error(diag_display_patch(&diag, locale))
    }

    /// 进程退出时递增所有代次、取消全部后台任务并关闭广播器通道，在宽限期内等待回收。
    pub async fn shutdown(&self) -> bool {
        {
            let mut ports = self.ports.lock().await;
            ports.run_id = ports.run_id.wrapping_add(1);
            ports.scanning = false;
        }
        {
            let mut lan = self.lan.lock().await;
            lan.run_id = lan.run_id.wrapping_add(1);
            lan.scanning = false;
        }
        {
            let mut diag = self.diag.lock().await;
            diag.run_id = diag.run_id.wrapping_add(1);
            diag.running = false;
        }
        let mut tasks = Vec::new();
        if let Some(task) = self.ports_task.lock().await.take() {
            tasks.push(task);
        }
        if let Some(task) = self.lan_task.lock().await.take() {
            tasks.push(task);
        }
        if let Some(task) = self.diag_task.lock().await.take() {
            tasks.push(task);
        }
        for task in &tasks {
            task.cancel.cancel();
        }
        let joined = tokio::time::timeout(SHUTDOWN_GRACE_PERIOD, async {
            for task in tasks {
                let _ = task.handle.await;
            }
        })
        .await;
        // 释放广播发送端，使 ViewRegistry 的单消费广播任务自然结束。
        *self.emitter.lock().await = None;
        joined.is_ok()
    }
}

/// 生成端口扫描表单字段补丁（仅用于 `view.open` 与预设切换，避免后台流式更新覆盖用户草稿）。
pub fn ports_form_patch(ports: &PortsState) -> Value {
    json!({
        "ports_host": ports.host,
        "ports_preset": ports.preset,
        "ports_is_custom": ports.preset == "custom",
        "ports_expr": ports.expr,
        "ports_timeout_ms": ports.timeout_ms.to_string(),
        "ports_probe_banner": ports.probe_banner,
    })
}

/// 生成端口扫描结果与进度展示补丁（只含只读展示绑定，可安全高频流式推送）。
pub fn ports_display_patch(ports: &PortsState, locale: Locale) -> Value {
    let progress = if ports.total == 0 {
        0.0
    } else {
        ((ports.completed as f64) / (ports.total as f64) * 100.0).clamp(0.0, 100.0)
    };
    let has_activity = ports.scanning || ports.total > 0;
    let mut summary = if ports.scanning {
        locale
            .text(Key::PortsSummaryScanning)
            .replace("{host}", &ports.scanned_host)
            .replace("{done}", &ports.completed.to_string())
            .replace("{total}", &ports.total.to_string())
            .replace("{open}", &ports.open_ports.len().to_string())
    } else if ports.cancelled && ports.total > 0 {
        locale
            .text(Key::PortsSummaryCancelled)
            .replace("{host}", &ports.scanned_host)
            .replace("{done}", &ports.completed.to_string())
            .replace("{total}", &ports.total.to_string())
            .replace("{open}", &ports.open_ports.len().to_string())
    } else if let Some(ms) = ports.elapsed_ms {
        let key = if ports.open_ports.is_empty() {
            Key::PortsSummaryNone
        } else {
            Key::PortsSummaryDone
        };
        locale
            .text(key)
            .replace("{host}", &ports.scanned_host)
            .replace("{total}", &ports.total.to_string())
            .replace("{open}", &ports.open_ports.len().to_string())
            .replace("{ms}", &ms.to_string())
    } else {
        String::new()
    };
    if !summary.is_empty() && !ports.open_ports.is_empty() && ports.selected_port.is_none() {
        summary.push_str(" · ");
        summary.push_str(locale.text(Key::SummaryClickRowHint));
    }

    let total_items = ports.open_ports.len();
    let total_pages = total_items.div_ceil(PAGE_SIZE).max(1);
    let page = ports.page.min(total_pages - 1);
    let start = page * PAGE_SIZE;
    let end = (start + PAGE_SIZE).min(total_items);
    let group_label = locale.text(Key::GroupOpenTcp);

    let items: Vec<Value> = ports.open_ports[start..end]
        .iter()
        .map(|item| {
            let endpoint = format_endpoint(&ports.scanned_host, item.port);
            let title = format!("{} · {} · {} ms", item.port, item.service, item.latency_ms);
            let hint = match &item.banner {
                Some(b) => format!("{endpoint} · {b}"),
                None => endpoint,
            };
            json!({
                "key": item.port.to_string(),
                "title": title,
                "group": group_label,
                "hint": hint,
            })
        })
        .collect();

    let selected = ports
        .selected_port
        .and_then(|p| ports.open_ports.iter().find(|item| item.port == p));

    let (
        has_selection,
        sel_endpoint,
        sel_service,
        sel_latency,
        sel_banner,
        sel_has_banner,
        sel_is_ssh,
        sel_can_open_browser,
    ) = match selected {
        Some(item) => {
            let endpoint = format_endpoint(&ports.scanned_host, item.port);
            let ssh = is_ssh_port(item.port, item.banner.as_deref());
            let can_open =
                safe_browser_url(&ports.scanned_host, item.port, item.banner.as_deref()).is_some();
            (
                true,
                endpoint,
                item.service.clone(),
                format!("{} ms", item.latency_ms),
                item.banner.clone().unwrap_or_default(),
                item.banner.is_some(),
                ssh,
                can_open,
            )
        }
        None => (
            false,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            false,
            false,
            false,
        ),
    };

    let page_label = locale
        .text(Key::PageLabel)
        .replace("{page}", &(page + 1).to_string())
        .replace("{pages}", &total_pages.to_string())
        .replace("{total}", &total_items.to_string());

    json!({
        "ports_scanning": ports.scanning,
        "ports_progress": progress,
        "ports_has_activity": has_activity,
        "ports_summary": summary,
        "ports_has_results": !ports.open_ports.is_empty(),
        "ports_items": items,
        "ports_selected_key": ports.selected_port.map(|p| p.to_string()).unwrap_or_default(),
        "ports_copied_key": ports.copied_key,
        "ports_has_pages": total_items > PAGE_SIZE,
        "ports_can_prev": page > 0,
        "ports_can_next": page + 1 < total_pages,
        "ports_page_label": page_label,
        "ports_has_selection": has_selection,
        "ports_sel_endpoint": sel_endpoint,
        "ports_sel_service": sel_service,
        "ports_sel_latency": sel_latency,
        "ports_sel_banner": sel_banner,
        "ports_sel_has_banner": sel_has_banner,
        "ports_sel_is_ssh": sel_is_ssh,
        "ports_sel_can_open_browser": sel_can_open_browser,
    })
}

/// 生成局域网发现表单与下拉选项补丁。
pub fn lan_form_patch(lan: &LanState, locale: Locale) -> Value {
    let mut options: Vec<Value> = lan
        .subnets
        .iter()
        .map(|subnet| {
            json!({
                "label": format!("{} ({} · {})", subnet.cidr, subnet.interface_name, subnet.local_ip),
                "value": subnet.cidr,
            })
        })
        .collect();
    options.push(json!({
        "label": locale.text(Key::CustomSubnetOption),
        "value": CUSTOM_SUBNET_VALUE,
    }));

    json!({
        "lan_selected_subnet": lan.selected_subnet,
        "lan_subnet_options": options,
        "lan_is_custom": lan.selected_subnet == CUSTOM_SUBNET_VALUE,
        "lan_custom_cidr": lan.custom_cidr,
        "lan_timeout_ms": lan.timeout_ms.to_string(),
    })
}

/// 生成局域网发现进度、列表与选中设备详情展示补丁。
pub fn lan_display_patch(lan: &LanState, locale: Locale) -> Value {
    let progress = if lan.total == 0 {
        0.0
    } else {
        ((lan.completed as f64) / (lan.total as f64) * 100.0).clamp(0.0, 100.0)
    };
    let has_activity = lan.scanning || lan.total > 0;
    let mut summary = if lan.scanning {
        locale
            .text(Key::LanSummaryScanning)
            .replace("{cidr}", &lan.scanned_cidr)
            .replace("{done}", &lan.completed.to_string())
            .replace("{total}", &lan.total.to_string())
            .replace("{found}", &lan.devices.len().to_string())
    } else if lan.cancelled && lan.total > 0 {
        locale
            .text(Key::LanSummaryCancelled)
            .replace("{cidr}", &lan.scanned_cidr)
            .replace("{done}", &lan.completed.to_string())
            .replace("{total}", &lan.total.to_string())
            .replace("{found}", &lan.devices.len().to_string())
    } else if let Some(ms) = lan.elapsed_ms {
        let key = if lan.devices.is_empty() {
            Key::LanSummaryNone
        } else {
            Key::LanSummaryDone
        };
        locale
            .text(key)
            .replace("{cidr}", &lan.scanned_cidr)
            .replace("{total}", &lan.total.to_string())
            .replace("{found}", &lan.devices.len().to_string())
            .replace("{ms}", &ms.to_string())
    } else {
        String::new()
    };
    if !summary.is_empty() && !lan.devices.is_empty() && lan.selected_ip.is_none() {
        summary.push_str(" · ");
        summary.push_str(locale.text(Key::SummaryClickRowHint));
    }

    let total_items = lan.devices.len();
    let total_pages = total_items.div_ceil(PAGE_SIZE).max(1);
    let page = lan.page.min(total_pages - 1);
    let start = page * PAGE_SIZE;
    let end = (start + PAGE_SIZE).min(total_items);
    let group_label = locale.text(Key::GroupLanDevice);

    let items: Vec<Value> = lan.devices[start..end]
        .iter()
        .map(|dev| {
            let rtt_part = dev
                .latency_ms
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| "ARP".to_owned());
            let title = match &dev.hostname {
                Some(name) => format!("{} · {} · {}", dev.ip, rtt_part, name),
                None => format!("{} · {}", dev.ip, rtt_part),
            };
            let mut hint_parts = Vec::new();
            if let Some(mac) = &dev.mac {
                hint_parts.push(format!("MAC {mac}"));
            }
            if !dev.open_ports.is_empty() {
                let p: Vec<String> = dev.open_ports.iter().map(u16::to_string).collect();
                hint_parts.push(format!("TCP {}", p.join(",")));
            }
            let hint = if hint_parts.is_empty() {
                dev.ip.clone()
            } else {
                hint_parts.join(" · ")
            };
            json!({
                "ip": dev.ip,
                "title": title,
                "group": group_label,
                "hint": hint,
            })
        })
        .collect();

    let selected = lan
        .selected_ip
        .as_deref()
        .and_then(|ip| lan.devices.iter().find(|d| d.ip == ip));
    let unknown = locale.text(Key::UnknownValue);
    let none = locale.text(Key::NoneValue);

    let (has_sel, sel_ip, sel_mac, sel_hostname, sel_latency, sel_ports) = match selected {
        Some(dev) => {
            let ports_str = if dev.open_ports.is_empty() {
                none.to_owned()
            } else {
                dev.open_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            (
                true,
                dev.ip.clone(),
                dev.mac.clone().unwrap_or_else(|| unknown.to_owned()),
                dev.hostname.clone().unwrap_or_else(|| unknown.to_owned()),
                dev.latency_ms
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_else(|| unknown.to_owned()),
                ports_str,
            )
        }
        None => (
            false,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ),
    };

    let page_label = locale
        .text(Key::PageLabel)
        .replace("{page}", &(page + 1).to_string())
        .replace("{pages}", &total_pages.to_string())
        .replace("{total}", &total_items.to_string());

    json!({
        "lan_scanning": lan.scanning,
        "lan_can_refresh": !lan.scanning,
        "lan_progress": progress,
        "lan_has_activity": has_activity,
        "lan_summary": summary,
        "lan_has_results": !lan.devices.is_empty(),
        "lan_items": items,
        "lan_selected_ip": lan.selected_ip.clone().unwrap_or_default(),
        "lan_copied_ip": lan.copied_ip,
        "lan_has_pages": total_items > PAGE_SIZE,
        "lan_can_prev": page > 0,
        "lan_can_next": page + 1 < total_pages,
        "lan_page_label": page_label,
        "lan_has_selection": has_sel,
        "lan_sel_ip": sel_ip,
        "lan_sel_mac": sel_mac,
        "lan_sel_hostname": sel_hostname,
        "lan_sel_latency": sel_latency,
        "lan_sel_ports": sel_ports,
    })
}

/// 生成诊断页签表单字段补丁。
pub fn diag_form_patch(diag: &DiagState) -> Value {
    json!({
        "diag_target": diag.target,
        "diag_port": diag.port_text,
        "diag_check_tls": diag.check_tls,
    })
}

/// 生成诊断结果展示补丁（DNS / RTT / TLS 证书状态徽章与键值卡）。
pub fn diag_display_patch(diag: &DiagState, locale: Locale) -> Value {
    let none = locale.text(Key::NoneValue);
    let Some(report) = &diag.report else {
        return json!({
            "diag_running": diag.running,
            "diag_has_result": false,
            "diag_host": "",
            "diag_ipv4": "",
            "diag_ipv6": "",
            "diag_has_ipv6": false,
            "diag_dns_ms": "",
            "diag_endpoint": "",
            "diag_rtt_summary": "",
            "diag_loss": "",
            "diag_has_tls": false,
            "diag_tls_badge": "",
            "diag_tls_ok": false,
            "diag_tls_warn": false,
            "diag_tls_danger": false,
            "diag_tls_subject": "",
            "diag_tls_san": "",
            "diag_tls_has_san": false,
            "diag_tls_issuer": "",
            "diag_tls_not_before": "",
            "diag_tls_not_after": "",
            "diag_tls_days": "",
            "diag_tls_error": "",
            "diag_tls_has_error": false,
        });
    };

    let ipv4_str = if report.dns.ipv4.is_empty() {
        none.to_owned()
    } else {
        report.dns.ipv4.join(", ")
    };
    let ipv6_str = report.dns.ipv6.join(", ");
    let rtt_summary = match (report.rtt.min_ms, report.rtt.avg_ms, report.rtt.max_ms) {
        (Some(min), Some(avg), Some(max)) => format!("{min} ms / {avg} ms / {max} ms"),
        _ => none.to_owned(),
    };
    let loss_str = format!(
        "{}% ({}/{})",
        report.rtt.loss_percent, report.rtt.succeeded, report.rtt.probes
    );

    let (
        has_tls,
        tls_badge,
        tls_ok,
        tls_warn,
        tls_danger,
        tls_subject,
        tls_san,
        tls_has_san,
        tls_issuer,
        tls_not_before,
        tls_not_after,
        tls_days,
        tls_error,
        tls_has_error,
    ) = match &report.tls {
        Some(tls) => {
            let (badge_key, ok, warn, danger) = match tls.status {
                TlsCertStatus::Valid => (Key::CertStatusValid, true, false, false),
                TlsCertStatus::Expiring => (Key::CertStatusExpiring, false, true, false),
                TlsCertStatus::Expired => (Key::CertStatusExpired, false, false, true),
                TlsCertStatus::Error => (Key::CertStatusError, false, false, true),
            };
            let days_str = match tls.days_remaining {
                Some(d) if d >= 0 => locale
                    .text(Key::DaysRemaining)
                    .replace("{days}", &d.to_string()),
                Some(d) => locale
                    .text(Key::DaysExpired)
                    .replace("{days}", &d.unsigned_abs().to_string()),
                None => none.to_owned(),
            };
            let san_joined = tls.san.join(", ");
            (
                true,
                locale.text(badge_key).to_owned(),
                ok,
                warn,
                danger,
                tls.subject_cn.clone().unwrap_or_else(|| none.to_owned()),
                san_joined.clone(),
                !san_joined.is_empty(),
                tls.issuer.clone().unwrap_or_else(|| none.to_owned()),
                tls.not_before.clone().unwrap_or_else(|| none.to_owned()),
                tls.not_after.clone().unwrap_or_else(|| none.to_owned()),
                days_str,
                tls.error.clone().unwrap_or_default(),
                tls.error.is_some(),
            )
        }
        None => (
            false,
            String::new(),
            false,
            false,
            false,
            String::new(),
            String::new(),
            false,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            false,
        ),
    };

    json!({
        "diag_running": diag.running,
        "diag_has_result": true,
        "diag_host": report.dns.host,
        "diag_ipv4": ipv4_str,
        "diag_ipv6": ipv6_str,
        "diag_has_ipv6": !report.dns.ipv6.is_empty(),
        "diag_dns_ms": format!("{} ms", report.dns.elapsed_ms),
        "diag_endpoint": report.rtt.endpoint,
        "diag_rtt_summary": rtt_summary,
        "diag_loss": loss_str,
        "diag_has_tls": has_tls,
        "diag_tls_badge": tls_badge,
        "diag_tls_ok": tls_ok,
        "diag_tls_warn": tls_warn,
        "diag_tls_danger": tls_danger,
        "diag_tls_subject": tls_subject,
        "diag_tls_san": tls_san,
        "diag_tls_has_san": tls_has_san,
        "diag_tls_issuer": tls_issuer,
        "diag_tls_not_before": tls_not_before,
        "diag_tls_not_after": tls_not_after,
        "diag_tls_days": tls_days,
        "diag_tls_error": tls_error,
        "diag_tls_has_error": tls_has_error,
    })
}

/// 为补丁显式清空面板顶部的内联错误提示。
pub fn with_cleared_error(mut patch: Value) -> Value {
    if let Some(obj) = patch.as_object_mut() {
        obj.insert("error".into(), Value::Null);
        obj.insert("show_error".into(), Value::Bool(false));
    }
    patch
}

/// 将对象补丁合并进目标键值表。
fn merge_object(target: &mut serde_json::Map<String, Value>, patch: Value) {
    if let Value::Object(entries) = patch {
        for (k, v) in entries {
            target.insert(k, v);
        }
    }
}

/// 解析来自视图动作的数字或数字字符串字段。
fn parse_u64_field(value: Option<&Value>) -> Option<u64> {
    match value {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// 将页码收紧在合法页数范围内。
pub fn clamp_page(page: &mut usize, total_items: usize) {
    let pages = total_items.div_ceil(PAGE_SIZE).max(1);
    if *page >= pages {
        *page = pages - 1;
    }
}
