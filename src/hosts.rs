//! Kerminal 已保存主机解析、可搜索下拉投影与 SSH 快捷命令构造。
//! @author kongweiguang

use std::collections::BTreeSet;

use serde_json::{Value, json};

/// 从宿主 `hosts.list` 解析出的可扫描网络主机元数据（仅公开字段，不含任何凭据）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedHost {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: Option<u16>,
    pub group_name: Option<String>,
    pub username: Option<String>,
}

/// 解析宿主 `hosts.list` 返回值，仅保留具备非空网络地址（`host`）的主机条目并按 `id` 去重。
///
/// 容错设计：宿主版本较旧、返回空对象或部分字段缺失时静默忽略无效条目，绝不阻塞面板打开。
pub fn parse_saved_hosts(value: &Value) -> Vec<SavedHost> {
    let Some(items) = value.get("hosts").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut hosts = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(id) = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(host) = obj
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if !seen.insert(id.to_owned()) {
            continue;
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(host)
            .to_owned();
        let port = obj
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0);
        let group_name = obj
            .get("group_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let username = obj
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        hosts.push(SavedHost {
            id: id.to_owned(),
            name,
            host: host.to_owned(),
            port,
            group_name,
            username,
        });
    }
    hosts
}

/// 生成供宿主多关键词搜索下拉框展示的主机标签，格式如 `生产网关 · 10.0.1.5 [生产]`。
///
/// 当主机显示名称与地址完全相同时省略重复段，避免展示成 `10.0.1.5 · 10.0.1.5`。
pub fn format_saved_host_label(entry: &SavedHost) -> String {
    let base = if entry.name.eq_ignore_ascii_case(&entry.host) {
        entry.host.clone()
    } else {
        format!("{} · {}", entry.name, entry.host)
    };
    match &entry.group_name {
        Some(group) => format!("{base} [{group}]"),
        None => base,
    }
}

/// 将已保存主机列表投影为 NativeView `select_options` 所需的 `{ label, value }` 数组。
pub fn saved_host_options(hosts: &[SavedHost]) -> Vec<Value> {
    hosts
        .iter()
        .map(|entry| {
            json!({
                "label": format_saved_host_label(entry),
                "value": entry.id,
            })
        })
        .collect()
}

/// 判断开放端口是否属于 SSH 服务（常见 22 / 2222 端口或 Banner 含 `SSH-` 协议头）。
pub fn is_ssh_port(port: u16, banner: Option<&str>) -> bool {
    matches!(port, 22 | 2222)
        || banner
            .map(|text| text.to_ascii_uppercase().contains("SSH-"))
            .unwrap_or(false)
}

/// 构造可直接粘贴到终端执行的 SSH 连接命令；默认 22 端口省略 `-p` 参数。
pub fn build_ssh_command(host: &str, port: Option<u16>) -> String {
    match port {
        None | Some(22) => format!("ssh {host}"),
        Some(p) => format!("ssh -p {p} {host}"),
    }
}
