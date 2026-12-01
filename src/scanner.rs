//! 有界并发 TCP 端口扫描引擎与轻量服务 Banner 探测。
//! @author kongweiguang

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use serde::Serialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, lookup_host},
    sync::Semaphore,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{
        BANNER_PROBE_TIMEOUT, MAX_BANNER_BYTES, MAX_PORT_SCAN_CONCURRENCY, MAX_PORT_TIMEOUT_MS,
        MIN_PORT_TIMEOUT_MS,
    },
    error::AppError,
    port_spec::{guess_service, normalize_host},
};

/// 单个开放端口的扫描结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OpenPort {
    pub port: u16,
    pub latency_ms: u64,
    pub service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

/// 端口扫描进度事件，供 UI 流式刷新使用。
#[derive(Clone, Debug)]
pub struct PortScanProgress {
    pub completed: usize,
    pub total: usize,
    pub discovered: Option<OpenPort>,
}

/// 整轮端口扫描的最终汇总结果。
#[derive(Clone, Debug, Serialize)]
pub struct PortScanReport {
    pub host: String,
    pub resolved_ip: String,
    pub scanned_ports: usize,
    pub completed_ports: usize,
    pub cancelled: bool,
    pub elapsed_ms: u64,
    pub open_ports: Vec<OpenPort>,
}

/// 校验端口扫描超时范围（100..=10000 ms）。
pub fn validate_port_timeout(timeout_ms: u64) -> Result<Duration, AppError> {
    if !(MIN_PORT_TIMEOUT_MS..=MAX_PORT_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(AppError::InvalidTimeout);
    }
    Ok(Duration::from_millis(timeout_ms))
}

/// 解析扫描目标主机为单个 IP 地址；优先返回 IPv4（兼容绝大多数本地与内网服务），否则回退 IPv6。
pub async fn resolve_target_ip(
    host: &str,
    cancel: &CancellationToken,
) -> Result<(String, IpAddr), AppError> {
    let normalized = normalize_host(host)?;
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return Ok((normalized, ip));
    }
    let lookup_fut = lookup_host((normalized.as_str(), 0));
    let resolved = tokio::select! {
        _ = cancel.cancelled() => return Err(AppError::Cancelled),
        res = lookup_fut => res.map_err(|_| AppError::DnsFailed(normalized.clone()))?,
    };
    let mut chosen = None;
    for addr in resolved {
        match addr.ip() {
            IpAddr::V4(v4) => {
                chosen = Some(IpAddr::V4(v4));
                break;
            }
            IpAddr::V6(v6) => {
                if chosen.is_none() {
                    chosen = Some(IpAddr::V6(v6));
                }
            }
        }
    }
    match chosen {
        Some(ip) => Ok((normalized, ip)),
        None => Err(AppError::DnsFailed(normalized)),
    }
}

/// 执行有界并发（最多 64 并发）的 TCP 端口扫描。
///
/// 每次端口探测结束通过 `on_progress` 通知调用方（调用方可自行节流推送 `view.update`）；
/// 取消令牌触发后立即停止派发新任务并回收在途任务，已发现的开放端口会按端口号升序返回。
pub async fn scan_ports<F>(
    host: &str,
    ports: Vec<u16>,
    timeout: Duration,
    probe_banner: bool,
    cancel: CancellationToken,
    mut on_progress: F,
) -> Result<PortScanReport, AppError>
where
    F: FnMut(PortScanProgress) + Send,
{
    let (normalized_host, target_ip) = resolve_target_ip(host, &cancel).await?;
    let started = Instant::now();
    let total = ports.len();
    let semaphore = Arc::new(Semaphore::new(MAX_PORT_SCAN_CONCURRENCY));
    let mut tasks = JoinSet::new();
    let mut open_ports = Vec::new();
    let mut completed = 0usize;

    for port in ports {
        if cancel.is_cancelled() {
            break;
        }
        let permit = tokio::select! {
            _ = cancel.cancelled() => break,
            permit = semaphore.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            }
        };
        let host_for_banner = normalized_host.clone();
        let task_cancel = cancel.clone();
        tasks.spawn(async move {
            let _permit = permit;
            probe_single_port(
                target_ip,
                &host_for_banner,
                port,
                timeout,
                probe_banner,
                task_cancel,
            )
            .await
        });
    }

    loop {
        if cancel.is_cancelled() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            break;
        }
        tokio::select! {
            _ = cancel.cancelled() => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                break;
            }
            next = tasks.join_next() => match next {
                Some(Ok(Some(open))) => {
                    completed += 1;
                    open_ports.push(open.clone());
                    on_progress(PortScanProgress {
                        completed,
                        total,
                        discovered: Some(open),
                    });
                }
                Some(Ok(None)) => {
                    completed += 1;
                    on_progress(PortScanProgress {
                        completed,
                        total,
                        discovered: None,
                    });
                }
                Some(Err(_)) => {
                    completed += 1;
                }
                None => break,
            }
        }
    }

    open_ports.sort_by_key(|item| item.port);
    Ok(PortScanReport {
        host: normalized_host,
        resolved_ip: target_ip.to_string(),
        scanned_ports: total,
        completed_ports: completed,
        cancelled: cancel.is_cancelled(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        open_ports,
    })
}

/// 探测单个 TCP 端口，并在连接成功后按需尝试轻量 Banner 抓取。
async fn probe_single_port(
    ip: IpAddr,
    host: &str,
    port: u16,
    timeout: Duration,
    probe_banner: bool,
    cancel: CancellationToken,
) -> Option<OpenPort> {
    let addr = SocketAddr::new(ip, port);
    let started = Instant::now();
    let connect_fut = tokio::time::timeout(timeout, TcpStream::connect(addr));
    let mut stream = tokio::select! {
        _ = cancel.cancelled() => return None,
        res = connect_fut => match res {
            Ok(Ok(stream)) => stream,
            _ => return None,
        }
    };
    let latency_ms = started.elapsed().as_millis() as u64;
    let banner = if probe_banner && !cancel.is_cancelled() {
        grab_banner(&mut stream, host, port, &cancel).await
    } else {
        None
    };
    let service = guess_service(port, banner.as_deref()).to_owned();
    Some(OpenPort {
        port,
        latency_ms,
        service,
        banner,
    })
}

/// 轻量安全 Banner 探测：
/// 1. 对已知主动发送欢迎语的服务或默认情况，先短时被动读取（SSH/FTP/SMTP/MySQL 等）；
/// 2. 若被动读取无数据，再按端口特征发送极简只读探测（Redis `PING` 或 HTTP `HEAD /`）；
/// 3. 过滤控制字符并截断长度，防止二进制噪声破坏单行展示。
async fn grab_banner(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    cancel: &CancellationToken,
) -> Option<String> {
    let is_http_port = matches!(
        port,
        80 | 81 | 3000 | 4000 | 5000 | 5173 | 7001 | 8000 | 8008 | 8080 | 8081 | 8888 | 9000 | 9090
    );
    let is_redis_port = port == 6379;

    // 主动请求类协议直接发送只读探针，避免白白等待被动超时。
    if is_http_port {
        let req = format!("HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        if write_with_timeout(stream, req.as_bytes(), cancel).await
            && let Some(raw) = read_with_timeout(stream, BANNER_PROBE_TIMEOUT, cancel).await
        {
            return extract_http_banner(&raw);
        }
        return None;
    }

    if is_redis_port {
        if write_with_timeout(stream, b"PING\r\n", cancel).await
            && let Some(raw) = read_with_timeout(stream, BANNER_PROBE_TIMEOUT, cancel).await
        {
            return sanitize_banner(&raw);
        }
        return None;
    }

    // 其余端口先被动等待欢迎语（如 SSH-2.0 / 220 FTP / 220 SMTP）。
    if let Some(raw) = read_with_timeout(stream, BANNER_PROBE_TIMEOUT, cancel).await {
        return sanitize_banner(&raw);
    }
    None
}

/// 在超时与取消约束下向流写入探针字节。
async fn write_with_timeout(
    stream: &mut TcpStream,
    data: &[u8],
    cancel: &CancellationToken,
) -> bool {
    let write_fut = tokio::time::timeout(BANNER_PROBE_TIMEOUT, stream.write_all(data));
    tokio::select! {
        _ = cancel.cancelled() => false,
        res = write_fut => matches!(res, Ok(Ok(()))),
    }
}

/// 在超时与取消约束下从流读取最多 `MAX_BANNER_BYTES * 2` 字节。
async fn read_with_timeout(
    stream: &mut TcpStream,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; MAX_BANNER_BYTES * 2];
    let read_fut = tokio::time::timeout(timeout, stream.read(&mut buf));
    let n = tokio::select! {
        _ = cancel.cancelled() => return None,
        res = read_fut => match res {
            Ok(Ok(n)) if n > 0 => n,
            _ => return None,
        }
    };
    buf.truncate(n);
    Some(buf)
}

/// 从 HTTP 响应头提取状态行与 `Server` 头，拼装为紧凑单行摘要。
fn extract_http_banner(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines();
    let status = lines.next()?.trim();
    if status.is_empty() {
        return None;
    }
    let server = lines.find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("server") {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
        None
    });
    let combined = match server {
        Some(srv) => format!("{status} · Server: {srv}"),
        None => status.to_owned(),
    };
    sanitize_banner(combined.as_bytes())
}

/// 清理 Banner 中的控制字符并截断首行，保证可安全展示在键值卡或表格中。
pub fn sanitize_banner(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let cleaned: String = first_line
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_BANNER_BYTES)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}
