//! 端口预设、端口表达式解析、服务名称推测与安全浏览器链接判定。
//! @author kongweiguang

use std::{collections::BTreeSet, net::IpAddr};

use crate::{config::MAX_SCAN_PORTS, error::AppError};

/// 常用运维端口预设（22 项），覆盖远程登录、Web、数据库、缓存与常见基础设施服务。
pub const PRESET_COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 6379, 8080,
    8443, 9000, 27017,
];

/// Web 服务常用端口预设。
pub const PRESET_WEB_PORTS: &[u16] = &[
    80, 81, 3000, 4000, 5000, 5173, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 443,
];

/// 数据库、消息队列与缓存常用端口预设。
pub const PRESET_DB_PORTS: &[u16] = &[
    1433, 1521, 3306, 5432, 5672, 6379, 7474, 8123, 9042, 9092, 9200, 11211, 27017,
];

/// 内置端口扫描预设枚举。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortPreset {
    Common,
    Web,
    Db,
}

impl PortPreset {
    /// 从字符串解析预设名；未知值返回 `None`，由调用方决定是否回退自定义模式。
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "common" => Some(Self::Common),
            "web" => Some(Self::Web),
            "db" => Some(Self::Db),
            _ => None,
        }
    }

    /// 返回排序去重后的端口集合。
    pub fn ports(self) -> Vec<u16> {
        let slice = match self {
            Self::Common => PRESET_COMMON_PORTS,
            Self::Web => PRESET_WEB_PORTS,
            Self::Db => PRESET_DB_PORTS,
        };
        let set: BTreeSet<u16> = slice.iter().copied().collect();
        set.into_iter().collect()
    }
}

/// 解析自定义端口表达式（如 `22,80,443,8000-8080`），返回升序去重后的端口列表。
///
/// 约束：拒绝 0 端口、逆序范围、空片段及超过 `MAX_SCAN_PORTS`（2048）的展开结果，
/// 在展开循环前先用整数差值判断上限，防止 `1-65535` 消耗无谓内存。
pub fn parse_port_spec(spec: &str) -> Result<Vec<u16>, AppError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidPortSpec);
    }
    let mut ports = BTreeSet::new();
    for raw_part in trimmed.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            return Err(AppError::InvalidPortSpec);
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start = parse_single_port(start_s)?;
            let end = parse_single_port(end_s)?;
            if start > end {
                return Err(AppError::InvalidPortSpec);
            }
            let span = usize::from(end - start) + 1;
            if span > MAX_SCAN_PORTS {
                return Err(AppError::TooManyPorts);
            }
            for port in start..=end {
                ports.insert(port);
                if ports.len() > MAX_SCAN_PORTS {
                    return Err(AppError::TooManyPorts);
                }
            }
        } else {
            let port = parse_single_port(part)?;
            ports.insert(port);
            if ports.len() > MAX_SCAN_PORTS {
                return Err(AppError::TooManyPorts);
            }
        }
    }
    if ports.is_empty() {
        return Err(AppError::InvalidPortSpec);
    }
    Ok(ports.into_iter().collect())
}

/// 解析单个非零 TCP 端口号（1..=65535）。
fn parse_single_port(raw: &str) -> Result<u16, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::InvalidPortSpec);
    }
    let port: u16 = trimmed.parse().map_err(|_| AppError::InvalidPortSpec)?;
    if port == 0 {
        return Err(AppError::InvalidPortSpec);
    }
    Ok(port)
}

/// 校验目标主机输入（主机名或 IP），拒绝空白、控制字符、空白符与带协议/路径的非法串。
pub fn normalize_host(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(AppError::InvalidHost);
    }
    // 支持 IPv6 方括号包裹输入如 `[::1]`
    let host = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if host.is_empty() {
        return Err(AppError::InvalidHost);
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_owned());
    }
    // 普通主机名只允许合法 DNS 标签字符与点号，拒绝斜杠、空格、冒号和控制字符。
    if host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
    {
        Ok(host.to_owned())
    } else {
        Err(AppError::InvalidHost)
    }
}

/// 根据端口号（以及可选 Banner 线索）推测常见服务名。
pub fn guess_service(port: u16, banner: Option<&str>) -> &'static str {
    if let Some(text) = banner {
        let upper = text.to_ascii_uppercase();
        if upper.starts_with("SSH-") {
            return "SSH";
        }
        if upper.starts_with("HTTP/") {
            return if matches!(port, 443 | 8443) {
                "HTTPS"
            } else {
                "HTTP"
            };
        }
        if upper.starts_with("220 ") && upper.contains("FTP") {
            return "FTP";
        }
        if upper.starts_with("220 ") && (upper.contains("SMTP") || upper.contains("ESMTP")) {
            return "SMTP";
        }
        if upper.starts_with("+PONG") || upper.contains("REDIS") || upper.starts_with("-NOAUTH") {
            return "Redis";
        }
        if upper.contains("MYSQL") || upper.contains("MARIADB") {
            return "MySQL";
        }
    }
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 | 81 | 3000 | 4000 | 5000 | 5173 | 8000 | 8008 | 8080 | 8081 | 8888 => "HTTP",
        110 => "POP3",
        135 => "MSRPC",
        143 => "IMAP",
        443 | 8443 => "HTTPS",
        445 => "SMB",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "MSSQL",
        1521 => "Oracle",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5672 => "AMQP",
        6379 => "Redis",
        7001 => "WebLogic",
        7474 => "Neo4j",
        8123 => "ClickHouse",
        9000 => "HTTP / MinIO",
        9042 => "Cassandra",
        9090 => "Prometheus",
        9092 => "Kafka",
        9200 => "Elasticsearch",
        11211 => "Memcached",
        27017 => "MongoDB",
        _ => "TCP",
    }
}

/// 格式化 `host:port` 展示串，IPv6 自动加方括号。
pub fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 判断某个开放端口是否适合生成浏览器打开链接，并执行安全策略检查。
///
/// 安全策略：
/// - HTTPS 端口（443、8443）允许生成 `https://` 链接；
/// - 明文 HTTP 端口仅对回环地址（`localhost` / `127.0.0.0/8` / `::1`）或 RFC1918 私网地址生成 `http://` 链接，
///   避免诱导用户在公网打开未加密页面。
pub fn safe_browser_url(host: &str, port: u16, banner: Option<&str>) -> Option<String> {
    let is_https = matches!(port, 443 | 8443);
    let looks_http = matches!(
        port,
        80 | 81 | 3000 | 4000 | 5000 | 5173 | 8000 | 8008 | 8080 | 8081 | 8888 | 9000 | 9090
    ) || banner
        .map(|b| b.to_ascii_uppercase().starts_with("HTTP/"))
        .unwrap_or(false);

    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };

    if is_https {
        return Some(if port == 443 {
            format!("https://{host_part}")
        } else {
            format!("https://{host_part}:{port}")
        });
    }

    if looks_http && is_local_or_rfc1918_host(host) {
        return Some(if port == 80 {
            format!("http://{host_part}")
        } else {
            format!("http://{host_part}:{port}")
        });
    }

    None
}

/// 判断主机是否为回环或 RFC1918 私网地址（允许明文 HTTP 外部打开）。
pub fn is_local_or_rfc1918_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unique_local(),
        Err(_) => false,
    }
}
