//! Sidecar 二进制入口：把标准输入输出接入 Kerminal Plugin RPC v1 循环。
//! @author kongweiguang

use std::process::ExitCode;

use kerminal_plugin_net_scanner::{controller::Controller, entry::serve};

/// 标准输出仅用于有界 NDJSON 协议帧，异常原因一律输出到标准错误。
#[tokio::main]
async fn main() -> ExitCode {
    let controller = Controller::new();
    match serve(&controller, tokio::io::stdin(), tokio::io::stdout()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("net-scanner sidecar stopped: {error}");
            ExitCode::FAILURE
        }
    }
}
