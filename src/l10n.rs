//! Sidecar 动态文案中英双语字典与静态资源键一致性校验。
//! @author kongweiguang

use std::sync::OnceLock;

/// 支持的界面语言；无法识别区域时统一回退英文，避免中英混杂。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Locale {
    Zh,
    En,
}

impl Locale {
    /// 首次调用时检测操作系统区域并缓存，避免每次请求重复读取环境。
    pub fn detect() -> Self {
        static CACHED: OnceLock<Locale> = OnceLock::new();
        *CACHED.get_or_init(|| {
            let tag = sys_locale::get_locale()
                .or_else(|| std::env::var("LANG").ok())
                .unwrap_or_default()
                .to_lowercase();
            if tag.starts_with("zh") {
                Self::Zh
            } else {
                Self::En
            }
        })
    }

    /// 按当前语言返回静态文案模板。
    pub fn text(self, key: Key) -> &'static str {
        let (zh, en) = key.pair();
        match self {
            Self::Zh => zh,
            Self::En => en,
        }
    }
}

/// Sidecar 动态拼装文案键，均成对声明中英文案以防止漏译。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key {
    GroupOpenTcp,
    GroupLanDevice,
    RecentTargetTag,
    CustomSubnetOption,
    PortsSummaryScanning,
    PortsSummaryDone,
    PortsSummaryCancelled,
    PortsSummaryNone,
    LanSummaryScanning,
    LanSummaryDone,
    LanSummaryCancelled,
    LanSummaryNone,
    SummaryClickRowHint,
    PageLabel,
    UnknownValue,
    NoneValue,
    CertStatusValid,
    CertStatusExpiring,
    CertStatusExpired,
    CertStatusError,
    DaysRemaining,
    DaysExpired,
    NotifySentToPorts,
    NotifySentToDiag,
    NotifyCopiedSsh,
    ErrInvalidHost,
    ErrInvalidPortSpec,
    ErrTooManyPorts,
    ErrInvalidTimeout,
    ErrInvalidCidr,
    ErrCidrNotPrivate,
    ErrCidrTooLarge,
    ErrNoPrivateInterface,
    ErrInvalidTarget,
    ErrInvalidPortNumber,
    ErrDnsFailed,
    ErrScanAlreadyRunning,
    ErrItemNotFound,
    ErrUnsafeExternalUrl,
    ErrCancelled,
}

impl Key {
    /// 全部动态文案成对维护，确保中英文语义与占位符完全一致。
    fn pair(self) -> (&'static str, &'static str) {
        match self {
            Self::GroupOpenTcp => ("OPEN · TCP", "OPEN · TCP"),
            Self::GroupLanDevice => ("LAN", "LAN"),
            Self::RecentTargetTag => ("最近", "Recent"),
            Self::CustomSubnetOption => ("自定义私网 CIDR…", "Custom private CIDR…"),
            Self::PortsSummaryScanning => (
                "正在扫描 {host}：{done}/{total} 端口，已发现 {open} 个开放",
                "Scanning {host}: {done}/{total} ports, {open} open",
            ),
            Self::PortsSummaryDone => (
                "已完成 {host}（{total} 端口），发现 {open} 个开放，用时 {ms} ms",
                "Finished {host} ({total} ports): {open} open in {ms} ms",
            ),
            Self::PortsSummaryCancelled => (
                "已停止扫描 {host}（{done}/{total} 端口），已发现 {open} 个开放",
                "Stopped scanning {host} ({done}/{total} ports): {open} open",
            ),
            Self::PortsSummaryNone => (
                "已完成 {host}（{total} 端口），未发现开放端口，用时 {ms} ms",
                "Finished {host} ({total} ports): no open ports found in {ms} ms",
            ),
            Self::LanSummaryScanning => (
                "正在探测 {cidr}：{done}/{total} 主机，已发现 {found} 台设备",
                "Discovering {cidr}: {done}/{total} hosts, {found} found",
            ),
            Self::LanSummaryDone => (
                "已完成 {cidr}（{total} 主机），发现 {found} 台活跃设备，用时 {ms} ms",
                "Finished {cidr} ({total} hosts): {found} active devices in {ms} ms",
            ),
            Self::LanSummaryCancelled => (
                "已停止探测 {cidr}（{done}/{total} 主机），已发现 {found} 台设备",
                "Stopped {cidr} ({done}/{total} hosts): {found} devices found",
            ),
            Self::LanSummaryNone => (
                "已完成 {cidr}（{total} 主机），未发现活跃设备，用时 {ms} ms",
                "Finished {cidr} ({total} hosts): no active devices found in {ms} ms",
            ),
            Self::SummaryClickRowHint => (
                "点击任意行查看详情与快捷操作",
                "Click any row for details & quick actions",
            ),
            Self::PageLabel => (
                "第 {page} / {pages} 页（共 {total} 项）",
                "Page {page} / {pages} ({total} total)",
            ),
            Self::UnknownValue => ("未知", "Unknown"),
            Self::NoneValue => ("无", "None"),
            Self::CertStatusValid => ("有效", "Valid"),
            Self::CertStatusExpiring => ("即将过期", "Expiring Soon"),
            Self::CertStatusExpired => ("已过期", "Expired"),
            Self::CertStatusError => ("握手/校验失败", "TLS Failed"),
            Self::DaysRemaining => ("{days} 天", "{days} days"),
            Self::DaysExpired => ("已过期 {days} 天", "Expired {days} days ago"),
            Self::NotifySentToPorts => (
                "已将 {ip} 填入「端口扫描」，可切换标签页直接扫描",
                "Filled {ip} into Port Scan; switch tabs to start scanning",
            ),
            Self::NotifySentToDiag => (
                "已将 {endpoint} 填入「连接与证书」，可切换标签页直接诊断",
                "Filled {endpoint} into Connection & TLS; switch tabs to diagnose",
            ),
            Self::NotifyCopiedSsh => ("已复制 SSH 命令：{cmd}", "Copied SSH command: {cmd}"),
            Self::ErrInvalidHost => (
                "请输入有效的目标主机名或 IP 地址",
                "Enter a valid target hostname or IP address",
            ),
            Self::ErrInvalidPortSpec => (
                "端口表达式无效，请使用如 22,80,443,8000-8080 的格式",
                "Invalid port expression; use formats like 22,80,443,8000-8080",
            ),
            Self::ErrTooManyPorts => (
                "单次最多扫描 2048 个端口，请缩小范围",
                "At most 2048 ports can be scanned at once; narrow the range",
            ),
            Self::ErrInvalidTimeout => (
                "超时时间超出允许范围",
                "Timeout is outside the allowed range",
            ),
            Self::ErrInvalidCidr => (
                "CIDR 格式无效，请使用如 192.168.1.0/24 的 IPv4 网段",
                "Invalid IPv4 CIDR; use a format like 192.168.1.0/24",
            ),
            Self::ErrCidrNotPrivate => (
                "出于安全限制，局域网发现仅允许私网或链路本地网段（10/8、172.16/12、192.168/16、169.254/16）",
                "For safety, LAN discovery only allows private or link-local IPv4 subnets (10/8, 172.16/12, 192.168/16, 169.254/16)",
            ),
            Self::ErrCidrTooLarge => (
                "网段过大，单次最多允许 1024 个地址（/22 或更小前缀）",
                "Subnet is too large; at most 1024 addresses (/22 or smaller) are allowed",
            ),
            Self::ErrNoPrivateInterface => (
                "未检测到活跃的私网 IPv4 网卡，请手动输入私网 CIDR",
                "No active private IPv4 interface detected; enter a private CIDR manually",
            ),
            Self::ErrInvalidTarget => (
                "请输入有效的主机名、IP 或 URL",
                "Enter a valid hostname, IP address, or URL",
            ),
            Self::ErrInvalidPortNumber => (
                "端口必须是 1 到 65535 之间的整数",
                "Port must be an integer between 1 and 65535",
            ),
            Self::ErrDnsFailed => ("无法解析主机名：{host}", "Failed to resolve host: {host}"),
            Self::ErrScanAlreadyRunning => (
                "当前已有扫描任务正在运行，请先停止后再试",
                "A scan is already running; stop it before starting another",
            ),
            Self::ErrItemNotFound => (
                "所选条目已不存在，请重新选择",
                "Selected item is no longer available",
            ),
            Self::ErrUnsafeExternalUrl => (
                "仅允许在浏览器中打开安全的 HTTPS 链接，或本机/私网 HTTP 链接",
                "Only HTTPS URLs or loopback/RFC1918 HTTP URLs can be opened externally",
            ),
            Self::ErrCancelled => ("操作已取消", "Operation cancelled"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 校验全部动态文案键在中英文下均非空。
    #[test]
    fn every_dynamic_key_has_both_languages() {
        let keys = [
            Key::GroupOpenTcp,
            Key::GroupLanDevice,
            Key::RecentTargetTag,
            Key::CustomSubnetOption,
            Key::PortsSummaryScanning,
            Key::PortsSummaryDone,
            Key::PortsSummaryCancelled,
            Key::PortsSummaryNone,
            Key::LanSummaryScanning,
            Key::LanSummaryDone,
            Key::LanSummaryCancelled,
            Key::LanSummaryNone,
            Key::SummaryClickRowHint,
            Key::PageLabel,
            Key::UnknownValue,
            Key::NoneValue,
            Key::CertStatusValid,
            Key::CertStatusExpiring,
            Key::CertStatusExpired,
            Key::CertStatusError,
            Key::DaysRemaining,
            Key::DaysExpired,
            Key::NotifySentToPorts,
            Key::NotifySentToDiag,
            Key::NotifyCopiedSsh,
            Key::ErrInvalidHost,
            Key::ErrInvalidPortSpec,
            Key::ErrTooManyPorts,
            Key::ErrInvalidTimeout,
            Key::ErrInvalidCidr,
            Key::ErrCidrNotPrivate,
            Key::ErrCidrTooLarge,
            Key::ErrNoPrivateInterface,
            Key::ErrInvalidTarget,
            Key::ErrInvalidPortNumber,
            Key::ErrDnsFailed,
            Key::ErrScanAlreadyRunning,
            Key::ErrItemNotFound,
            Key::ErrUnsafeExternalUrl,
            Key::ErrCancelled,
        ];
        for key in keys {
            let (zh, en) = key.pair();
            assert!(!zh.trim().is_empty(), "{key:?} zh empty");
            assert!(!en.trim().is_empty(), "{key:?} en empty");
        }
    }

    /// 校验 `panel.json` 中所有 `%key%` 均在 `en.json` 和 `zh-CN.json` 中存在且两份字典键集合一致。
    #[test]
    fn static_keys_match_view_and_both_locales() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let view = std::fs::read_to_string(root.join("resources/views/panel.json")).unwrap();
        let english: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("resources/l10n/en.json")).unwrap())
                .unwrap();
        let chinese: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("resources/l10n/zh-CN.json")).unwrap())
                .unwrap();

        let mut used = Vec::new();
        let mut rest = view.as_str();
        while let Some(start) = rest.find('%') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('%') else {
                break;
            };
            used.push(after[..end].to_owned());
            rest = &after[end + 1..];
        }
        assert!(!used.is_empty(), "panel.json must reference l10n keys");
        for key in used {
            for (name, table) in [("en", &english), ("zh-CN", &chinese)] {
                assert!(
                    table
                        .get(&key)
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|text| !text.trim().is_empty()),
                    "{name}.json missing key: {key}"
                );
            }
        }
        english_and_chinese_match(&english, &chinese);
    }

    /// 校验 `panel.json` 中引用的全部图标均在已验证的宿主内置 Lucide 图标白名单内。
    #[test]
    fn panel_icons_are_valid_builtin_lucide_names() {
        const VALID_ICONS: &[&str] = &[
            "play",
            "circle-stop",
            "refresh-cw",
            "chevron-left",
            "chevron-right",
            "external-link",
            "activity",
            "terminal",
            "search",
        ];
        fn collect_icons(node: &serde_json::Value, out: &mut Vec<String>) {
            if let Some(obj) = node.as_object() {
                if let Some(icon) = obj.get("icon").and_then(serde_json::Value::as_str) {
                    out.push(icon.to_owned());
                }
                for value in obj.values() {
                    collect_icons(value, out);
                }
            } else if let Some(arr) = node.as_array() {
                for item in arr {
                    collect_icons(item, out);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let view: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("resources/views/panel.json")).unwrap(),
        )
        .unwrap();
        let mut icons = Vec::new();
        collect_icons(&view["root"], &mut icons);
        assert!(!icons.is_empty(), "panel.json should declare button icons");
        for icon in icons {
            assert!(
                VALID_ICONS.contains(&icon.as_str()),
                "unexpected icon name in panel.json: {icon}"
            );
        }
    }

    fn english_and_chinese_match(english: &serde_json::Value, chinese: &serde_json::Value) {
        let mut en_keys: Vec<_> = english.as_object().unwrap().keys().cloned().collect();
        let mut zh_keys: Vec<_> = chinese.as_object().unwrap().keys().cloned().collect();
        en_keys.sort();
        zh_keys.sort();
        assert_eq!(en_keys, zh_keys);
    }
}
