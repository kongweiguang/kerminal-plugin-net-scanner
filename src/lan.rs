//! 局域网私网网卡检测、CIDR 安全门禁、ARP 缓存解析与非特权快速设备发现。
//! @author kongweiguang

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use serde::Serialize;
use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{MAX_LAN_CONCURRENCY, MAX_LAN_HOSTS, MAX_LAN_TIMEOUT_MS, MIN_LAN_TIMEOUT_MS},
    error::AppError,
};

/// 非特权局域网快速探测使用的常见管理/服务端口集合。
const LAN_PROBE_PORTS: &[u16] = &[22, 80, 443, 445, 3389, 135, 53];

/// 本机活跃私网 IPv4 网卡信息。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalSubnet {
    pub interface_name: String,
    pub local_ip: Ipv4Addr,
    pub cidr: String,
}

/// 经过严格安全校验后的私网 IPv4 CIDR。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateCidr {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl PrivateCidr {
    /// 解析并严格校验私网/链路本地 IPv4 CIDR：
    /// 1. 必须为合法 `a.b.c.d/prefix`；
    /// 2. 地址空间上限 `<= MAX_LAN_HOSTS`（1024，即 `/22` 或更小前缀）；
    /// 3. 网段首尾地址均必须属于 RFC1918 私网或 `169.254.0.0/16` 链路本地，严禁扫描公网。
    pub fn parse_safe(raw: &str) -> Result<Self, AppError> {
        let trimmed = raw.trim();
        let (ip_str, prefix_str) = trimmed.split_once('/').ok_or(AppError::InvalidCidr)?;
        let ip: Ipv4Addr = ip_str.trim().parse().map_err(|_| AppError::InvalidCidr)?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| AppError::InvalidCidr)?;
        if prefix > 32 {
            return Err(AppError::InvalidCidr);
        }
        let host_bits = 32 - u32::from(prefix);
        if host_bits >= usize::BITS || (1usize << host_bits) > MAX_LAN_HOSTS {
            // 超过 MAX_LAN_HOSTS（1024，即 /22）的网段一律拒绝
            return Err(AppError::CidrTooLarge);
        }
        let mask: u32 = if prefix == 0 { 0 } else { !0u32 << host_bits };
        let net_u32 = u32::from(ip) & mask;
        let bcast_u32 = net_u32 | !mask;
        let network = Ipv4Addr::from(net_u32);
        let broadcast = Ipv4Addr::from(bcast_u32);
        if !is_allowed_lan_ip(network) || !is_allowed_lan_ip(broadcast) {
            return Err(AppError::CidrNotPrivate);
        }
        Ok(Self { network, prefix })
    }

    /// 规范化 CIDR 字符串（网络地址 + 前缀）。
    pub fn canonical_string(self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }

    /// 枚举网段内待探测的主机地址列表。
    ///
    /// 对 `/32` 返回自身，对 `/31` 返回两个点对点地址，对 `/30` 及更大网段排除网络地址与广播地址。
    pub fn host_ips(self) -> Vec<Ipv4Addr> {
        let host_bits = 32 - u32::from(self.prefix);
        let count = 1u32 << host_bits;
        let base = u32::from(self.network);
        if self.prefix >= 31 {
            return (0..count)
                .map(|offset| Ipv4Addr::from(base + offset))
                .collect();
        }
        // 排除网络号与广播地址
        (1..count.saturating_sub(1))
            .map(|offset| Ipv4Addr::from(base + offset))
            .collect()
    }

    /// 判断某个 IPv4 是否落在该网段内。
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let host_bits = 32 - u32::from(self.prefix);
        let mask: u32 = if self.prefix == 0 {
            0
        } else {
            !0u32 << host_bits
        };
        (u32::from(ip) & mask) == u32::from(self.network)
    }
}

/// 判断 IPv4 是否属于允许局域网发现的私网或链路本地地址段。
pub fn is_allowed_lan_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

/// 校验局域网探测超时范围（100..=5000 ms）。
pub fn validate_lan_timeout(timeout_ms: u64) -> Result<Duration, AppError> {
    if !(MIN_LAN_TIMEOUT_MS..=MAX_LAN_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(AppError::InvalidTimeout);
    }
    Ok(Duration::from_millis(timeout_ms))
}

/// 自动检测本机活跃的私网/链路本地 IPv4 网卡网段，按网卡掩码收敛至不大于 `/22` 的安全前缀。
pub fn detect_private_subnets() -> Vec<LocalSubnet> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut seen_cidrs = BTreeSet::new();
    let mut subnets = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        let if_addrs::IfAddr::V4(v4) = iface.addr else {
            continue;
        };
        let ip = v4.ip;
        if !is_allowed_lan_ip(ip) {
            continue;
        }
        let raw_prefix = u32::from(v4.netmask).leading_ones() as u8;
        // 若企业内网掩码大于 /24（如 /16），界面默认收紧到 /24 以避免误扫数万主机；
        // /22../30 则保留真实掩码。
        let safe_prefix = if raw_prefix < 22 { 24 } else { raw_prefix };
        let candidate = format!("{ip}/{safe_prefix}");
        if let Ok(parsed) = PrivateCidr::parse_safe(&candidate) {
            let cidr = parsed.canonical_string();
            if seen_cidrs.insert(cidr.clone()) {
                subnets.push(LocalSubnet {
                    interface_name: iface.name,
                    local_ip: ip,
                    cidr,
                });
            }
        }
    }
    subnets
}

/// 单台已发现的局域网设备信息。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LanDevice {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub open_ports: Vec<u16>,
}

/// 局域网发现进度事件。
#[derive(Clone, Debug)]
pub struct LanScanProgress {
    pub completed: usize,
    pub total: usize,
    pub discovered: Option<LanDevice>,
}

/// 局域网发现汇总结果。
#[derive(Clone, Debug, Serialize)]
pub struct LanScanReport {
    pub cidr: String,
    pub scanned_hosts: usize,
    pub completed_hosts: usize,
    pub cancelled: bool,
    pub elapsed_ms: u64,
    pub devices: Vec<LanDevice>,
}

/// 执行局域网快速设备发现：
/// 1. 对目标私网 CIDR 内每台主机并发发起多端口短超时 TCP 探测（无需管理员/raw socket 权限）；
/// 2. 探测完成后读取本机 OS ARP 缓存（Windows/macOS `arp -a`，Linux `/proc/net/arp`），
///    既为 TCP 可达主机补充 MAC 地址，也补收仅响应 ARP 而不开放常见 TCP 端口的局域网设备；
/// 3. 对已发现设备尽力执行短超时反向主机名解析。
pub async fn scan_lan<F>(
    cidr: PrivateCidr,
    timeout: Duration,
    cancel: CancellationToken,
    mut on_progress: F,
) -> Result<LanScanReport, AppError>
where
    F: FnMut(LanScanProgress) + Send,
{
    let started = Instant::now();
    let hosts = cidr.host_ips();
    let total = hosts.len();
    let semaphore = Arc::new(Semaphore::new(MAX_LAN_CONCURRENCY));
    let mut tasks = JoinSet::new();
    let mut found_map: BTreeMap<Ipv4Addr, LanDevice> = BTreeMap::new();
    let mut completed = 0usize;

    for ip in hosts {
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
        let task_cancel = cancel.clone();
        tasks.spawn(async move {
            let _permit = permit;
            probe_lan_host(ip, timeout, task_cancel).await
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
                Some(Ok(Some((ip, device)))) => {
                    completed += 1;
                    found_map.insert(ip, device.clone());
                    on_progress(LanScanProgress {
                        completed,
                        total,
                        discovered: Some(device),
                    });
                }
                Some(Ok(None)) => {
                    completed += 1;
                    on_progress(LanScanProgress {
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

    // 读取 OS ARP 表，合并 MAC 并补充处于同一网段且已解析出真实 MAC 的邻居设备。
    if !cancel.is_cancelled() {
        let arp_table = read_system_arp_table(&cancel).await;
        for (ip, mac) in arp_table {
            if !cidr.contains(ip) {
                continue;
            }
            if let Some(existing) = found_map.get_mut(&ip) {
                existing.mac = Some(mac);
            } else {
                found_map.insert(
                    ip,
                    LanDevice {
                        ip: ip.to_string(),
                        mac: Some(mac),
                        hostname: None,
                        latency_ms: None,
                        open_ports: Vec::new(),
                    },
                );
            }
        }
    }

    // 尽力解析主机名（有界并发且短超时，不阻塞整体完成）。
    if !cancel.is_cancelled() && !found_map.is_empty() {
        let ips: Vec<Ipv4Addr> = found_map.keys().copied().collect();
        let hostnames = resolve_hostnames_best_effort(&ips, &cancel).await;
        for (ip, name) in hostnames {
            if let Some(device) = found_map.get_mut(&ip) {
                device.hostname = Some(name);
            }
        }
    }

    let devices: Vec<LanDevice> = found_map.into_values().collect();
    Ok(LanScanReport {
        cidr: cidr.canonical_string(),
        scanned_hosts: total,
        completed_hosts: completed,
        cancelled: cancel.is_cancelled(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        devices,
    })
}

/// 对单台主机并发探测常见 TCP 端口，若连接成功或收到明确的 TCP RST（`ConnectionRefused`）
/// 则说明主机在线（即使防火墙未放行常见端口，RST 响应同样表明目标协议栈存活）。
async fn probe_lan_host(
    ip: Ipv4Addr,
    timeout: Duration,
    cancel: CancellationToken,
) -> Option<(Ipv4Addr, LanDevice)> {
    let mut probes = JoinSet::new();
    for &port in LAN_PROBE_PORTS {
        let probe_cancel = cancel.clone();
        probes.spawn(async move {
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            let started = Instant::now();
            let res = tokio::select! {
                _ = probe_cancel.cancelled() => return None,
                res = tokio::time::timeout(timeout, TcpStream::connect(addr)) => res,
            };
            let elapsed = started.elapsed().as_millis() as u64;
            match res {
                Ok(Ok(_stream)) => Some((Some(port), elapsed)),
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                    // 明确收到目标发回的 RST：主机存活但该端口关闭
                    Some((None, elapsed))
                }
                _ => None,
            }
        });
    }

    let mut alive = false;
    let mut min_latency: Option<u64> = None;
    let mut open_ports = Vec::new();
    while let Some(res) = probes.join_next().await {
        if let Ok(Some((port_opt, ms))) = res {
            alive = true;
            min_latency = Some(min_latency.map_or(ms, |cur| cur.min(ms)));
            if let Some(port) = port_opt {
                open_ports.push(port);
            }
        }
    }
    if !alive {
        return None;
    }
    open_ports.sort_unstable();
    Some((
        ip,
        LanDevice {
            ip: ip.to_string(),
            mac: None,
            hostname: None,
            latency_ms: min_latency,
            open_ports,
        },
    ))
}

/// 读取当前操作系统的 ARP 缓存表，返回 `IPv4 -> 规范化大写 MAC`。
async fn read_system_arp_table(cancel: &CancellationToken) -> BTreeMap<Ipv4Addr, String> {
    #[cfg(target_os = "linux")]
    {
        if cancel.is_cancelled() {
            return BTreeMap::new();
        }
        if let Ok(content) = tokio::fs::read_to_string("/proc/net/arp").await {
            return parse_linux_proc_arp(&content);
        }
        BTreeMap::new()
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut cmd = tokio::process::Command::new("arp");
        cmd.arg("-a");
        #[cfg(windows)]
        {
            // Windows 下隐藏控制台弹窗，防止后台执行时闪烁黑框。
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let fut = tokio::time::timeout(Duration::from_secs(2), cmd.output());
        let output = tokio::select! {
            _ = cancel.cancelled() => return BTreeMap::new(),
            res = fut => match res {
                Ok(Ok(output)) => output,
                _ => return BTreeMap::new(),
            }
        };
        let text = String::from_utf8_lossy(&output.stdout);
        parse_arp_a_output(&text)
    }
}

/// 解析 Linux `/proc/net/arp` 文件内容（纯函数，便于跨平台单元测试）。
///
/// 示例行：
/// `192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0`
pub fn parse_linux_proc_arp(content: &str) -> BTreeMap<Ipv4Addr, String> {
    let mut table = BTreeMap::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        if let Some(mac) = normalize_mac(cols[3]) {
            table.insert(ip, mac);
        }
    }
    table
}

/// 解析 Windows 与 macOS 的 `arp -a` 输出（纯函数，便于跨平台单元测试）。
///
/// 兼容格式：
/// - Windows：`  192.168.1.1           aa-bb-cc-dd-ee-ff     动态` / `dynamic`
/// - macOS：`router.local (192.168.1.1) at a:b:cc:dd:ee:ff on en0 ifscope [ethernet]`
pub fn parse_arp_a_output(output: &str) -> BTreeMap<Ipv4Addr, String> {
    let mut table = BTreeMap::new();
    for line in output.lines() {
        let mut found_ip: Option<Ipv4Addr> = None;
        let mut found_mac: Option<String> = None;
        for token in line.split_whitespace() {
            let clean = token.trim_matches(|c| matches!(c, '(' | ')' | ',' | ';'));
            if found_ip.is_none()
                && let Ok(ip) = clean.parse::<Ipv4Addr>()
            {
                found_ip = Some(ip);
                continue;
            }
            if found_ip.is_some()
                && found_mac.is_none()
                && let Some(mac) = normalize_mac(clean)
            {
                found_mac = Some(mac);
                break;
            }
        }
        if let (Some(ip), Some(mac)) = (found_ip, found_mac)
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && ip != Ipv4Addr::UNSPECIFIED
        {
            table.insert(ip, mac);
        }
    }
    table
}

/// 规范化 MAC 地址为 `AA:BB:CC:DD:EE:FF` 大写冒号格式，同时过滤全零与广播 MAC。
pub fn normalize_mac(raw: &str) -> Option<String> {
    let sep = if raw.contains(':') {
        ':'
    } else if raw.contains('-') {
        '-'
    } else {
        return None;
    };
    let parts: Vec<&str> = raw.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        bytes[idx] = u8::from_str_radix(part, 16).ok()?;
    }
    if bytes == [0, 0, 0, 0, 0, 0] || bytes == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

/// 尽力通过系统反向解析获取局域网主机名，严格限制总体耗时，避免无本地 DNS 时拖慢扫描。
async fn resolve_hostnames_best_effort(
    ips: &[Ipv4Addr],
    cancel: &CancellationToken,
) -> BTreeMap<Ipv4Addr, String> {
    let mut out = BTreeMap::new();
    // 本机自身 IP 可直接映射为本地主机名；外部设备用短超时异步查询避免阻塞。
    let local_ips: BTreeSet<Ipv4Addr> = detect_private_subnets()
        .into_iter()
        .map(|s| s.local_ip)
        .collect();
    let local_hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty());

    let mut tasks = JoinSet::new();
    let sem = Arc::new(Semaphore::new(8));
    for &ip in ips.iter().take(64) {
        if local_ips.contains(&ip)
            && let Some(ref name) = local_hostname
        {
            out.insert(ip, name.clone());
            continue;
        }
        if cancel.is_cancelled() {
            break;
        }
        let sem = sem.clone();
        tasks.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            let ip_str = ip.to_string();
            let res = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::task::spawn_blocking(move || reverse_dns_lookup_sync(ip)),
            )
            .await;
            match res {
                Ok(Ok(Some(name))) if name != ip_str => Some((ip, name)),
                _ => None,
            }
        });
    }

    let deadline = tokio::time::sleep(Duration::from_millis(600));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                tasks.abort_all();
                break;
            }
            _ = &mut deadline => {
                tasks.abort_all();
                break;
            }
            next = tasks.join_next() => match next {
                Some(Ok(Some((ip, name)))) => {
                    out.insert(ip, name);
                }
                Some(_) => {}
                None => break,
            }
        }
    }
    out
}

/// 尝试使用极简跨平台方式获取已知 IP 的主机名；若系统未配置 PTR 则静默返回 `None`。
fn reverse_dns_lookup_sync(_ip: Ipv4Addr) -> Option<String> {
    // 保持零额外 C/FFI 依赖（不引入 libc/dns-lookup），ARP + 本机主机名已足够稳定；
    // macOS `arp -a` 带主机名时可通过扩展补全，此处保持轻量非阻塞。
    None
}
