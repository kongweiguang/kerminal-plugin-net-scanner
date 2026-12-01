//! `mcp.call` 外部 MCP 工具分发：实现 `scan_ports`、`scan_lan` 与 `diagnose_host`。
//! @author kongweiguang

use kerminal_plugin_sdk::{Error, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{DEFAULT_LAN_TIMEOUT_MS, DEFAULT_PORT_TIMEOUT_MS},
    diag::diagnose_host,
    error::AppError,
    l10n::Locale,
    lan::{PrivateCidr, detect_private_subnets, scan_lan, validate_lan_timeout},
    port_spec::{PortPreset, parse_port_spec},
    scanner::{scan_ports, validate_port_timeout},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanPortsArgs {
    host: String,
    #[serde(default)]
    ports: Option<String>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    probe_banner: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanLanArgs {
    #[serde(default)]
    cidr: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnoseHostArgs {
    target: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    check_tls: Option<bool>,
}

/// 分派宿主发来的 `mcp.call` 请求，返回符合 `McpCallResult` 协议的载荷。
pub async fn handle_mcp_call(params: Value, cancel: CancellationToken) -> Result<Value> {
    let tool = params
        .get("tool")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(-32602, "missing tool"))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let locale = Locale::detect();
    match tool {
        "scan_ports" => run_scan_ports(arguments, locale, cancel).await,
        "scan_lan" => run_scan_lan(arguments, locale, cancel).await,
        "diagnose_host" => run_diagnose_host(arguments, locale, cancel).await,
        other => Err(Error::new(-32602, format!("unknown mcp tool: {other}"))),
    }
}

/// 执行 `scan_ports` MCP 工具。
async fn run_scan_ports(
    arguments: Value,
    locale: Locale,
    cancel: CancellationToken,
) -> Result<Value> {
    let args: ScanPortsArgs = serde_json::from_value(arguments)
        .map_err(|_| Error::new(-32602, "invalid scan_ports arguments"))?;

    let ports = if let Some(expr) = args.ports.as_deref().filter(|s| !s.trim().is_empty()) {
        match parse_port_spec(expr) {
            Ok(list) => list,
            Err(err) => return Ok(mcp_business_error(&err, locale)),
        }
    } else if let Some(preset_name) = args.preset.as_deref() {
        let Some(preset) = PortPreset::parse(preset_name) else {
            return Ok(mcp_business_error(&AppError::InvalidPortSpec, locale));
        };
        preset.ports()
    } else {
        PortPreset::Common.ports()
    };

    let timeout = match validate_port_timeout(args.timeout_ms.unwrap_or(DEFAULT_PORT_TIMEOUT_MS)) {
        Ok(d) => d,
        Err(err) => return Ok(mcp_business_error(&err, locale)),
    };
    let probe_banner = args.probe_banner.unwrap_or(true);

    match scan_ports(&args.host, ports, timeout, probe_banner, cancel, |_| {}).await {
        Ok(report) => {
            let summary = format!(
                "Scanned {} ({}) across {} ports in {} ms: {} open.",
                report.host,
                report.resolved_ip,
                report.scanned_ports,
                report.elapsed_ms,
                report.open_ports.len()
            );
            Ok(mcp_ok(
                summary,
                serde_json::to_value(&report).unwrap_or_default(),
            ))
        }
        Err(err) => Ok(mcp_business_error(&err, locale)),
    }
}

/// 执行 `scan_lan` MCP 工具，同样强制执行私网/链路本地且 `<= 1024` 主机安全门禁。
async fn run_scan_lan(
    arguments: Value,
    locale: Locale,
    cancel: CancellationToken,
) -> Result<Value> {
    let args: ScanLanArgs = serde_json::from_value(arguments)
        .map_err(|_| Error::new(-32602, "invalid scan_lan arguments"))?;

    let raw_cidr = match args
        .cidr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => c.to_owned(),
        None => match detect_private_subnets().into_iter().next() {
            Some(first) => first.cidr,
            None => return Ok(mcp_business_error(&AppError::NoPrivateInterface, locale)),
        },
    };

    let cidr = match PrivateCidr::parse_safe(&raw_cidr) {
        Ok(c) => c,
        Err(err) => return Ok(mcp_business_error(&err, locale)),
    };
    let timeout = match validate_lan_timeout(args.timeout_ms.unwrap_or(DEFAULT_LAN_TIMEOUT_MS)) {
        Ok(d) => d,
        Err(err) => return Ok(mcp_business_error(&err, locale)),
    };

    match scan_lan(cidr, timeout, cancel, |_| {}).await {
        Ok(report) => {
            let summary = format!(
                "Discovered {} device(s) in {} ({} hosts scanned in {} ms).",
                report.devices.len(),
                report.cidr,
                report.scanned_hosts,
                report.elapsed_ms
            );
            Ok(mcp_ok(
                summary,
                serde_json::to_value(&report).unwrap_or_default(),
            ))
        }
        Err(err) => Ok(mcp_business_error(&err, locale)),
    }
}

/// 执行 `diagnose_host` MCP 工具。
async fn run_diagnose_host(
    arguments: Value,
    locale: Locale,
    cancel: CancellationToken,
) -> Result<Value> {
    let args: DiagnoseHostArgs = serde_json::from_value(arguments)
        .map_err(|_| Error::new(-32602, "invalid diagnose_host arguments"))?;

    match diagnose_host(&args.target, args.port, args.check_tls, cancel).await {
        Ok(report) => {
            let rtt_desc = match (report.rtt.min_ms, report.rtt.avg_ms, report.rtt.max_ms) {
                (Some(min), Some(avg), Some(max)) => format!("RTT {min}/{avg}/{max} ms"),
                _ => "TCP unreachable".to_owned(),
            };
            let tls_desc = match &report.tls {
                Some(tls) => format!(", TLS={:?} (verified={})", tls.status, tls.verified),
                None => String::new(),
            };
            let summary = format!(
                "Diagnosed {} ({}): DNS {} ms, {} (loss {}%){}.",
                report.target,
                report.rtt.endpoint,
                report.dns.elapsed_ms,
                rtt_desc,
                report.rtt.loss_percent,
                tls_desc
            );
            Ok(mcp_ok(
                summary,
                serde_json::to_value(&report).unwrap_or_default(),
            ))
        }
        Err(err) => Ok(mcp_business_error(&err, locale)),
    }
}

/// 构造成功的 MCP 工具返回载荷。
fn mcp_ok(text: String, structured: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "structured_content": structured,
        "is_error": false,
    })
}

/// 构造业务失败的 MCP 工具返回载荷（包含本地化说明与错误码）。
fn mcp_business_error(err: &AppError, locale: Locale) -> Value {
    let message = err.localized_message(locale);
    json!({
        "content": [{ "type": "text", "text": message }],
        "structured_content": {
            "error_code": err.rpc_code(),
            "message": message,
        },
        "is_error": true,
    })
}
