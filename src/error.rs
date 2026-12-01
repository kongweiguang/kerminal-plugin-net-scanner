//! 强类型业务错误与 JSON-RPC 私有业务错误码（`-32199..=-32100`）映射。
//! @author kongweiguang

use kerminal_plugin_sdk::Error as RpcError;

use crate::l10n::{Key, Locale};

/// JSON-RPC 插件业务错误码：输入格式或内容无效。
pub const ERROR_INVALID_INPUT: i32 = -32100;
/// JSON-RPC 插件业务错误码：安全策略拒绝（如公网网段或非安全外部 URL）。
pub const ERROR_SAFETY_REJECTED: i32 = -32101;
/// JSON-RPC 插件业务错误码：同类型任务已在运行。
pub const ERROR_ALREADY_RUNNING: i32 = -32102;
/// JSON-RPC 插件业务错误码：目标解析或网络操作失败。
pub const ERROR_NETWORK: i32 = -32103;
/// JSON-RPC 插件业务错误码：操作已取消。
pub const ERROR_CANCELLED: i32 = -32104;
/// JSON-RPC 插件业务错误码：找不到可用的本地私网网卡或条目。
pub const ERROR_NOT_FOUND: i32 = -32105;

/// 插件内部强类型错误，禁止把底层调试信息直接透传到用户界面。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppError {
    InvalidHost,
    InvalidPortSpec,
    TooManyPorts,
    InvalidTimeout,
    InvalidCidr,
    CidrNotPrivate,
    CidrTooLarge,
    NoPrivateInterface,
    InvalidTarget,
    InvalidPortNumber,
    DnsFailed(String),
    ScanAlreadyRunning,
    ItemNotFound,
    UnsafeExternalUrl,
    Cancelled,
}

impl AppError {
    /// 映射为稳定的 JSON-RPC 插件业务错误码（全部落在 `-32199..=-32100`）。
    pub fn rpc_code(&self) -> i32 {
        match self {
            Self::InvalidHost
            | Self::InvalidPortSpec
            | Self::TooManyPorts
            | Self::InvalidTimeout
            | Self::InvalidCidr
            | Self::InvalidTarget
            | Self::InvalidPortNumber => ERROR_INVALID_INPUT,
            Self::CidrNotPrivate | Self::CidrTooLarge | Self::UnsafeExternalUrl => {
                ERROR_SAFETY_REJECTED
            }
            Self::ScanAlreadyRunning => ERROR_ALREADY_RUNNING,
            Self::DnsFailed(_) => ERROR_NETWORK,
            Self::NoPrivateInterface | Self::ItemNotFound => ERROR_NOT_FOUND,
            Self::Cancelled => ERROR_CANCELLED,
        }
    }

    /// 转换为用户可读的本地化错误文案，确保协议错误消息与面板 `$error` 逐字一致。
    pub fn localized_message(&self, locale: Locale) -> String {
        match self {
            Self::InvalidHost => locale.text(Key::ErrInvalidHost).to_owned(),
            Self::InvalidPortSpec => locale.text(Key::ErrInvalidPortSpec).to_owned(),
            Self::TooManyPorts => locale.text(Key::ErrTooManyPorts).to_owned(),
            Self::InvalidTimeout => locale.text(Key::ErrInvalidTimeout).to_owned(),
            Self::InvalidCidr => locale.text(Key::ErrInvalidCidr).to_owned(),
            Self::CidrNotPrivate => locale.text(Key::ErrCidrNotPrivate).to_owned(),
            Self::CidrTooLarge => locale.text(Key::ErrCidrTooLarge).to_owned(),
            Self::NoPrivateInterface => locale.text(Key::ErrNoPrivateInterface).to_owned(),
            Self::InvalidTarget => locale.text(Key::ErrInvalidTarget).to_owned(),
            Self::InvalidPortNumber => locale.text(Key::ErrInvalidPortNumber).to_owned(),
            Self::DnsFailed(host) => locale.text(Key::ErrDnsFailed).replace("{host}", host),
            Self::ScanAlreadyRunning => locale.text(Key::ErrScanAlreadyRunning).to_owned(),
            Self::ItemNotFound => locale.text(Key::ErrItemNotFound).to_owned(),
            Self::UnsafeExternalUrl => locale.text(Key::ErrUnsafeExternalUrl).to_owned(),
            Self::Cancelled => locale.text(Key::ErrCancelled).to_owned(),
        }
    }

    /// 构造带本地化安全文案的 SDK RPC 错误。
    pub fn to_rpc_error(&self, locale: Locale) -> RpcError {
        RpcError::new(self.rpc_code(), self.localized_message(locale))
    }
}
