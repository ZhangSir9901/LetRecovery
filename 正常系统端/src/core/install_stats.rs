//! 本文件核心作用：匿名安装统计占位模块（定制版已彻底移除所有安装统计生成与网络上报逻辑）。

use lr_core::install_stats::InstallTicket;

/// 定制版已移除匿名安装统计，开始安装时不再生成令牌也不再发起任何网络请求。
pub fn begin_install(_mode: &'static str, _running_in_pe: bool, _enabled: bool) {}

/// 定制版始终返回 `None`，不会向 PE 或新系统传递统计凭据。
pub fn current_ticket() -> Option<InstallTicket> {
    None
}

/// 交接完成占位函数（不执行任何操作）。
pub fn finish_handoff() {}

/// 安装失败或取消占位函数（不发起任何网络请求）。
pub fn report_failed(_reason: &'static str) {}
