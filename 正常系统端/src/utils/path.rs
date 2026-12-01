//! 本文件核心作用：提供正常系统端程序目录、受管缓存目录及默认下载保存目录（d:\sys）解析。
use std::path::PathBuf;

/// 获取程序所在目录
pub fn get_exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 获取 bin 目录路径
pub fn get_bin_dir() -> PathBuf {
    get_exe_dir().join("bin")
}

/// 获取联网下载 PE 的受管缓存目录。
///
/// `bin/pe` 是随包分发、允许用户自行定制的本地 PE；联网下载必须放在独立目录，
/// 才能在后续使用时继续按服务端声明的 SHA-256/MD5 严格校验。
pub fn get_pe_download_cache_dir() -> PathBuf {
    dirs::cache_dir()
        .map(|directory| directory.join("LetRecovery").join("pe"))
        .unwrap_or_else(|| get_exe_dir().join("cache").join("pe"))
}

/// 获取 tools 目录路径
///
/// 工具类原来各自一个文件夹（如 tools\SpaceSniffer.exe），现已直接平铺到 bin 根目录。
pub fn get_tools_dir() -> PathBuf {
    get_bin_dir()
}

/// 获取 drivers 目录路径（bin/drivers）
pub fn get_drivers_dir() -> PathBuf {
    get_bin_dir().join("drivers")
}

/// 用户分区脚本目录（新布局：bin/diskpart）。
///
/// 优先返回 bin/diskpart；若不存在则回退到 exe 同级的旧位置 diskpart——
/// 这样既兼容把目录挪进 bin 之前的旧包，也兼容重启进 PE 后从数据目录读取暂存脚本
/// （PE 中 exe 同级即数据目录、其下为暂存的 diskpart\）。
pub fn get_diskpart_scripts_dir() -> PathBuf {
    let in_bin = get_bin_dir().join("diskpart");
    if in_bin.exists() {
        in_bin
    } else {
        get_exe_dir().join("diskpart")
    }
}

/// 获取 uefiseven 目录路径（bin/uefiseven）
pub fn get_uefiseven_dir() -> PathBuf {
    get_bin_dir().join("uefiseven")
}

/// 根据本机是否存在 D 盘返回默认下载保存目录（有 D 盘返回 `d:\sys`，否则回退 `c:\sys`）。
pub fn default_download_dir_for_d_drive(has_d_drive: bool) -> PathBuf {
    if has_d_drive {
        PathBuf::from(r"d:\sys")
    } else {
        PathBuf::from(r"c:\sys")
    }
}

/// 获取系统镜像与软件下载的统一默认保存目录（优先 `d:\sys`）。
pub fn get_default_download_dir() -> PathBuf {
    default_download_dir_for_d_drive(std::path::Path::new(r"D:\").exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_download_dir_prefers_d_sys_with_c_fallback() {
        assert_eq!(
            default_download_dir_for_d_drive(true),
            PathBuf::from(r"d:\sys")
        );
        assert_eq!(
            default_download_dir_for_d_drive(false),
            PathBuf::from(r"c:\sys")
        );
    }
}
