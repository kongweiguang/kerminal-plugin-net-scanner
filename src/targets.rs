//! 最近与已发现目标汇总、可搜索下拉投影及 SSH 快捷命令构造。
//! @author kongweiguang

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::{
    l10n::{Key, Locale},
    lan::LanDevice,
};

/// 会话内最多保留的最近扫描/诊断目标数，避免下拉列表无限膨胀。
pub const MAX_RECENT_TARGETS: usize = 32;

/// 将目标主机写入最近使用列表头部（MRU 排序、去重、受 `MAX_RECENT_TARGETS` 上限约束）。
pub fn record_recent_host(list: &mut Vec<String>, raw_host: &str) {
    let host = raw_host.trim();
    if host.is_empty() {
        return;
    }
    list.retain(|existing| !existing.eq_ignore_ascii_case(host));
    list.insert(0, host.to_owned());
    if list.len() > MAX_RECENT_TARGETS {
        list.truncate(MAX_RECENT_TARGETS);
    }
}

/// 合并「局域网发现」在线设备与最近扫描/诊断目标，投影为 NativeView `select_options`。
///
/// 排序与去重策略：
/// - 优先展示局域网已发现设备（附带主机名线索如 `192.168.1.56 · router.local [LAN]`）；
/// - 再追加用户最近扫描/诊断过的其他目标（如 `example.com [最近]`），按大小写无关去重。
pub fn build_recent_target_options(
    lan_devices: &[LanDevice],
    recent_hosts: &[String],
    locale: Locale,
) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut options = Vec::new();
    let lan_tag = locale.text(Key::GroupLanDevice);
    let recent_tag = locale.text(Key::RecentTargetTag);

    for dev in lan_devices {
        let ip = dev.ip.trim();
        if ip.is_empty() || !seen.insert(ip.to_ascii_lowercase()) {
            continue;
        }
        let label = match dev
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty() && !name.eq_ignore_ascii_case(ip))
        {
            Some(hostname) => format!("{ip} · {hostname} [{lan_tag}]"),
            None => format!("{ip} [{lan_tag}]"),
        };
        options.push(json!({
            "label": label,
            "value": ip,
        }));
    }

    for host in recent_hosts {
        let trimmed = host.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_ascii_lowercase()) {
            continue;
        }
        options.push(json!({
            "label": format!("{trimmed} [{recent_tag}]"),
            "value": trimmed,
        }));
    }

    options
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
