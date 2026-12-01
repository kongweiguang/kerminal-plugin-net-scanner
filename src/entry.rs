//! Sidecar 协议路由装配与退出时后台扫描任务回收。
//! @author kongweiguang

use std::{io, sync::Arc};

use kerminal_plugin_sdk::Router;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    config::{PLUGIN_ID, PLUGIN_VERSION},
    controller::Controller,
    mcp::handle_mcp_call,
    rpc::ViewRegistry,
};

/// 组装 SDK 路由，注册全部视图生命周期方法与 `mcp.call`。
///
/// 保留方法 `initialize` / `initialized` / `$/ping` / `shutdown` 由 SDK 内置处理，
/// 注册失败立即中止启动，避免运行期暴露半成品路由。
pub fn build_router(views: Arc<ViewRegistry>) -> io::Result<Router> {
    let mut router = Router::new(PLUGIN_ID, PLUGIN_VERSION);

    let v_open = Arc::clone(&views);
    router
        .method("view.open", move |cx, params, cancel| {
            let views = Arc::clone(&v_open);
            async move { views.open(&cx, params, cancel).await }
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message))?;

    let v_action = Arc::clone(&views);
    router
        .method("view.action", move |cx, params, cancel| {
            let views = Arc::clone(&v_action);
            async move { views.action(&cx, params, cancel).await }
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message))?;

    let v_snap = Arc::clone(&views);
    router
        .method("view.snapshot", move |_cx, _params, _cancel| {
            let views = Arc::clone(&v_snap);
            async move { views.snapshot_state().await }
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message))?;

    let v_close = Arc::clone(&views);
    router
        .method("view.close", move |_cx, params, _cancel| {
            let views = Arc::clone(&v_close);
            async move { views.close(params).await }
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message))?;

    router
        .method("mcp.call", move |_cx, params, cancel| async move {
            handle_mcp_call(params, cancel).await
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message))?;

    Ok(router)
}

/// 在给定异步流上运行插件协议循环，并在循环结束（shutdown/EOF/错误）后强制取消并回收全部后台扫描任务。
pub async fn serve<R, W>(controller: &Arc<Controller>, input: R, output: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let views = ViewRegistry::new(Arc::clone(controller));
    let router = build_router(views)?;
    let result = router.run_with_io(input, output).await;
    let reclaimed = controller.shutdown().await;
    match (result, reclaimed) {
        (Ok(()), true) => Ok(()),
        (Ok(()), false) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "shutdown timed out waiting for background scan tasks",
        )),
        (Err(err), true) => Err(err),
        (Err(err), false) => Err(io::Error::new(
            err.kind(),
            format!("{err}; shutdown timed out waiting for background scan tasks"),
        )),
    }
}
