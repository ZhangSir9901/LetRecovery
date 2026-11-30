//! 本文件核心作用：错误报告占位模块（定制版已彻底移除匿名统计与日志上传网络请求）。

use anyhow::Result;
use std::path::Path;
use std::time::Duration;

/// 定制版已移除匿名错误上报功能，直接返回 `None` 且不发起任何网络请求。
pub fn send_error_report(
    _log_path: &Path,
    _stage: &str,
    _wait: Duration,
) -> Option<Result<String>> {
    None
}

/// 定制版已移除匿名日志上传功能，直接返回停用提示且不发起任何网络请求。
pub fn upload_log(_log: &str, _stage: &str) -> Result<String> {
    anyhow::bail!("匿名错误上报已在当前定制版本中移除")
}
