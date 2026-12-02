//! 插件身份标识、视图常量及并发/安全预算上限。
//! @author kongweiguang

use std::time::Duration;

/// 插件唯一标识，与 `kerminal-plugin.json` 的 `id` 严格一致。
pub const PLUGIN_ID: &str = "kongweiguang.net-scanner";
/// 插件版本号，从 `Cargo.toml` 同步读取并与 `kerminal-plugin.json` 的 `version` 保持一致。
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 声明式原生面板视图标识。
pub const VIEW_ID: &str = "net.scanner.panel";
/// 视图持久化快照格式版本号。
pub const VIEW_STATE_VERSION: u32 = 1;

/// 自定义端口表达式单次扫描允许的最大端口数。
pub const MAX_SCAN_PORTS: usize = 2048;
/// TCP 端口扫描并发上限，避免打满本地临时端口或文件描述符。
pub const MAX_PORT_SCAN_CONCURRENCY: usize = 64;
/// 局域网扫描允许的最大主机数量（`/22` 网段含 1024 个地址）。
pub const MAX_LAN_HOSTS: usize = 1024;
/// 局域网发现探测并发上限。
pub const MAX_LAN_CONCURRENCY: usize = 64;

/// 端口扫描单端口超时下限（毫秒）。
pub const MIN_PORT_TIMEOUT_MS: u64 = 100;
/// 端口扫描单端口超时上限（毫秒）。
pub const MAX_PORT_TIMEOUT_MS: u64 = 10_000;
/// 端口扫描默认单端口超时（毫秒）。
pub const DEFAULT_PORT_TIMEOUT_MS: u64 = 600;

/// 局域网探测单次超时下限（毫秒）。
pub const MIN_LAN_TIMEOUT_MS: u64 = 100;
/// 局域网探测单次超时上限（毫秒）。
pub const MAX_LAN_TIMEOUT_MS: u64 = 5_000;
/// 局域网探测默认单次超时（毫秒）。
pub const DEFAULT_LAN_TIMEOUT_MS: u64 = 400;

/// Banner 探测读取超时，独立于连接超时，防止静默端口拖慢整轮扫描。
pub const BANNER_PROBE_TIMEOUT: Duration = Duration::from_millis(450);
/// 单条 Banner 保留的最大字节数，避免恶意服务返回超大响应占用内存。
pub const MAX_BANNER_BYTES: usize = 256;

/// 诊断 TCP RTT 探测次数与单次连接超时。
pub const DIAG_RTT_PROBES: usize = 4;
pub const DIAG_TCP_TIMEOUT: Duration = Duration::from_millis(2500);
pub const DIAG_TLS_TIMEOUT: Duration = Duration::from_millis(4000);
/// 证书剩余天数低于该阈值时标记为警告状态。
pub const TLS_WARN_DAYS: i64 = 14;

/// 每页展示 12 条结果：既远低于宿主 `flat-copy-list` 的 64 条上限，又能让结果列表与下方
/// 选中详情卡片和快捷按钮在同一视口内同屏可见，避免点击列表行后详情落在视口外。
pub const PAGE_SIZE: usize = 12;
/// 实时流式推送 `view.update` 的最小节流间隔，确保界面流畅且不积压通道。
pub const STREAM_THROTTLE_INTERVAL: Duration = Duration::from_millis(120);
/// 进程退出时等待后台扫描任务取消回收的最大宽限时间。
pub const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_millis(1500);
/// 自定义网段在下拉列表中的保留哨兵值。
pub const CUSTOM_SUBNET_VALUE: &str = "__custom__";
