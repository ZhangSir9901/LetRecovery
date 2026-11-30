//! 本文件核心作用：定义四态自定义软件部署契约、C盘/D盘/自定义路径策略、纯Rust无压缩ZIP目录打包器及首次登录PowerShell部署辅助函数。

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::scoped_temp_file::ScopedTempFile;

pub const MAX_FOLDER_ZIP_BYTES: u64 = 3_800_000_000;

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallDrivePreference {
    #[default]
    PreferDDrive,
    ForceCDrive,
    CustomPath,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareInstallLocationConfig {
    #[serde(default)]
    pub preference: InstallDrivePreference,
    #[serde(default)]
    pub custom_directory: String,
}

impl SoftwareInstallLocationConfig {
    pub fn is_default(&self) -> bool {
        self.preference == InstallDrivePreference::PreferDDrive
            && self.custom_directory.trim().is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        let trimmed = self.custom_directory.trim();
        if trimmed.chars().count() > 260 || trimmed.chars().any(|ch| ch.is_control()) {
            bail!("custom install directory contains invalid characters or is too long");
        }
        if self.preference == InstallDrivePreference::CustomPath {
            validate_absolute_base_directory(trimmed, "custom install directory")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomDeployKind {
    #[default]
    Installer,
    ArchivePortable,
    SingleExePortable,
    FolderPortable,
    SmartAuto,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomSourceKind {
    Local,
    #[default]
    DirectUrl,
    Lanzou,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerFrameworkHint {
    #[default]
    Generic,
    InnoSetup,
    Nsis,
    Msi,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomPackageSpec {
    #[serde(default)]
    pub is_local: bool,
    #[serde(default)]
    pub source_kind: CustomSourceKind,
    #[serde(default)]
    pub extraction_code: String,
    #[serde(default)]
    pub custom_silent_args: String,
    #[serde(default)]
    pub local_relative_path: String,
    #[serde(default)]
    pub deploy_kind: CustomDeployKind,
    #[serde(default)]
    pub installer_framework: InstallerFrameworkHint,
    #[serde(default)]
    pub install_subdir: String,
    #[serde(default)]
    pub override_install_dir: String,
    #[serde(default)]
    pub shortcut_target_rel: String,
    #[serde(default)]
    pub shortcut_name: String,
    #[serde(default = "default_true")]
    pub create_desktop_shortcut: bool,
    #[serde(default = "default_true")]
    pub create_start_menu_shortcut: bool,
    #[serde(default)]
    pub optional_reg_rel: String,
    #[serde(default)]
    pub location_policy: SoftwareInstallLocationConfig,
}

impl Default for CustomPackageSpec {
    fn default() -> Self {
        Self {
            is_local: false,
            source_kind: CustomSourceKind::DirectUrl,
            extraction_code: String::new(),
            custom_silent_args: String::new(),
            local_relative_path: String::new(),
            deploy_kind: CustomDeployKind::Installer,
            installer_framework: InstallerFrameworkHint::Generic,
            install_subdir: String::new(),
            override_install_dir: String::new(),
            shortcut_target_rel: String::new(),
            shortcut_name: String::new(),
            create_desktop_shortcut: true,
            create_start_menu_shortcut: true,
            optional_reg_rel: String::new(),
            location_policy: SoftwareInstallLocationConfig::default(),
        }
    }
}

pub fn validate_custom_package_spec(spec: &CustomPackageSpec) -> Result<()> {
    spec.location_policy.validate()?;
    if spec.extraction_code.chars().count() > 64
        || spec.extraction_code.chars().any(|ch| ch.is_control())
    {
        bail!("extraction_code contains invalid characters or is too long");
    }
    if spec.custom_silent_args.chars().count() > 240
        || spec.custom_silent_args.chars().any(|ch| ch.is_control())
    {
        bail!("custom_silent_args contains invalid characters or is too long");
    }
    if spec.is_local || !spec.local_relative_path.is_empty() {
        validate_relative_subpath(&spec.local_relative_path, "local_relative_path", false)?;
    }
    if !spec.install_subdir.trim().is_empty() {
        validate_single_directory_name(spec.install_subdir.trim(), "install_subdir")?;
    }
    if !spec.override_install_dir.trim().is_empty() {
        validate_absolute_base_directory(spec.override_install_dir.trim(), "override_install_dir")?;
    }
    if !spec.shortcut_target_rel.trim().is_empty() {
        validate_relative_subpath(
            spec.shortcut_target_rel.trim(),
            "shortcut_target_rel",
            false,
        )?;
    }
    if !spec.optional_reg_rel.trim().is_empty() {
        validate_relative_subpath(spec.optional_reg_rel.trim(), "optional_reg_rel", false)?;
    }
    if !spec.shortcut_name.trim().is_empty() {
        validate_shortcut_display_name(spec.shortcut_name.trim())?;
    }
    Ok(())
}

pub fn sanitize_subdir_name(raw: &str, fallback: &str) -> String {
    let mut cleaned = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    let trimmed = cleaned.trim().trim_matches('.');
    let candidate = if trimmed.is_empty() || is_reserved_dos_name(trimmed) {
        fallback.trim().trim_matches('.')
    } else {
        trimmed
    };
    if candidate.is_empty() || is_reserved_dos_name(candidate) {
        "App".to_owned()
    } else {
        candidate.chars().take(80).collect()
    }
}

pub fn infer_remote_installer_framework(
    filename: &str,
    silent_command: &str,
) -> InstallerFrameworkHint {
    let lower_file = filename.trim().to_ascii_lowercase();
    let lower_cmd = silent_command.trim().to_ascii_lowercase();
    if lower_file.ends_with(".msi")
        || lower_cmd.starts_with("msiexec.exe")
        || lower_cmd.starts_with("msiexec ")
    {
        InstallerFrameworkHint::Msi
    } else if lower_cmd.contains("/verysilent") {
        InstallerFrameworkHint::InnoSetup
    } else if lower_cmd == "\"{installer}\" /s" || lower_cmd == "{installer} /s" {
        InstallerFrameworkHint::Nsis
    } else {
        InstallerFrameworkHint::Generic
    }
}

fn validate_absolute_base_directory(value: &str, label: &str) -> Result<()> {
    let len = value.chars().count();
    if !(4..=200).contains(&len) || value.chars().any(|ch| ch.is_control()) {
        bail!("{label} length or control characters are invalid");
    }
    let bytes = value.as_bytes();
    let drive = bytes[0] as char;
    if !drive.is_ascii_alphabetic()
        || !('C'..='Z').contains(&drive.to_ascii_uppercase())
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        bail!("{label} must be a Windows drive-rooted path like D:\\Program Files");
    }
    if value.contains('/') || value.contains("..") {
        bail!("{label} must use backslashes and may not contain '..'");
    }
    let rest = &value[3..];
    let segments: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        bail!("{label} must specify a subfolder rather than a bare drive root");
    }
    let first_lower = segments[0].to_ascii_lowercase();
    if matches!(
        first_lower.as_str(),
        "windows" | "letrecovery_scripts" | "letrecovery_pe" | "$recycle.bin"
    ) {
        bail!("{label} points into a protected system folder");
    }
    for segment in segments {
        validate_single_directory_name(segment, label)?;
    }
    Ok(())
}

fn validate_single_directory_name(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.chars().count() > 120
        || value == "."
        || value == ".."
        || value.ends_with(['.', ' '])
        || value.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        || is_reserved_dos_name(value)
    {
        bail!("{label} is not a safe Windows directory name: {value}");
    }
    Ok(())
}

fn validate_relative_subpath(value: &str, label: &str, allow_empty: bool) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        if allow_empty {
            return Ok(());
        }
        bail!("{label} cannot be empty");
    }
    if trimmed.chars().count() > 240
        || trimmed.chars().any(|ch| ch.is_control())
        || trimmed.starts_with(['/', '\\'])
        || trimmed.contains(':')
    {
        bail!("{label} must be a safe relative path");
    }
    let mut count = 0usize;
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(part) => {
                let text = part
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("{label} contains invalid Unicode"))?;
                if text
                    .chars()
                    .any(|ch| matches!(ch, '*' | '?' | '"' | '<' | '>' | '|'))
                {
                    bail!("{label} contains invalid path characters");
                }
                count += 1;
            }
            _ => bail!("{label} contains disallowed path traversal"),
        }
    }
    if count == 0 {
        bail!("{label} has no path segments");
    }
    Ok(())
}

fn validate_shortcut_display_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.chars().count() > 120
        || value == "."
        || value == ".."
        || value.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        bail!("shortcut_name contains invalid characters");
    }
    Ok(())
}

fn is_reserved_dos_name(value: &str) -> bool {
    let stem = value.split('.').next().unwrap_or(value);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[derive(Debug)]
struct ZipCentralRecord {
    name_bytes: Vec<u8>,
    crc32: u32,
    size: u32,
    local_header_offset: u32,
    is_dir: bool,
}

/// 将本地便携软件目录流式打包为标准无压缩（STORE）UTF-8 ZIP 文件，避免重装暂存散落文件。
pub fn pack_directory_to_store_zip(source_dir: &Path, destination_zip: &Path) -> Result<u64> {
    let src_meta = std::fs::symlink_metadata(source_dir)
        .with_context(|| format!("inspect directory {}", source_dir.display()))?;
    if !src_meta.is_dir() || src_meta.file_type().is_symlink() || is_reparse_point(&src_meta) {
        bail!(
            "portable folder is not an ordinary directory: {}",
            source_dir.display()
        );
    }

    let parent = destination_zip
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("destination zip has no parent directory"))?;
    std::fs::create_dir_all(parent)?;

    let mut items: Vec<(String, PathBuf, bool, u64)> = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut total_payload_bytes = 0_u64;

    for entry in WalkDir::new(source_dir).follow_links(false) {
        let entry = entry.with_context(|| format!("walk {}", source_dir.display()))?;
        let path = entry.path();
        if path == source_dir {
            continue;
        }
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspect {}", path.display()))?;
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            bail!(
                "portable folder contains unsupported symlink or reparse point: {}",
                path.display()
            );
        }
        let rel = path
            .strip_prefix(source_dir)
            .with_context(|| format!("strip prefix {}", path.display()))?;
        let mut archive_name = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let is_dir = meta.is_dir();
        if is_dir && !archive_name.ends_with('/') {
            archive_name.push('/');
        }
        if !seen_names.insert(archive_name.to_ascii_lowercase()) {
            bail!("case-colliding entry in portable folder: {archive_name}");
        }
        let size = if is_dir { 0 } else { meta.len() };
        total_payload_bytes = total_payload_bytes
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("portable folder size overflow"))?;
        if total_payload_bytes > MAX_FOLDER_ZIP_BYTES {
            bail!("portable folder exceeds ZIP32 size limit");
        }
        items.push((archive_name, path.to_path_buf(), is_dir, size));
    }

    if items.iter().all(|(_, _, is_dir, _)| *is_dir) {
        bail!(
            "portable folder contains no files: {}",
            source_dir.display()
        );
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));

    let (temp_guard, mut writer) = ScopedTempFile::create_writer_in(parent, "lr-dirzip", "zip")?;
    let mut written_offset = 0_u64;
    let mut records = Vec::with_capacity(items.len());
    let mut buffer = vec![0_u8; 256 * 1024];

    for (archive_name, full_path, is_dir, size) in items {
        let name_bytes = archive_name.into_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| anyhow::anyhow!("archive entry name exceeds 65535 bytes"))?;
        let local_offset = u32::try_from(written_offset)
            .map_err(|_| anyhow::anyhow!("zip archive offset exceeds 4 GiB"))?;
        let size_u32 = u32::try_from(size)
            .map_err(|_| anyhow::anyhow!("single file exceeds 4 GiB ZIP32 limit"))?;

        let crc = if is_dir {
            0
        } else {
            compute_file_crc32(&full_path, &mut buffer)?
        };

        // Write Local File Header (30 bytes + name)
        write_local_file_header(&mut writer, &name_bytes, name_len, crc, size_u32)?;
        written_offset = written_offset
            .checked_add(30 + u64::from(name_len))
            .ok_or_else(|| anyhow::anyhow!("zip offset overflow"))?;

        if !is_dir {
            let mut reader = File::open(&full_path)
                .with_context(|| format!("open {} for zip packing", full_path.display()))?;
            let mut copied = 0_u64;
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buffer[..n])?;
                copied += n as u64;
            }
            if copied != size {
                bail!("file changed while packing {}", full_path.display());
            }
            written_offset = written_offset
                .checked_add(copied)
                .ok_or_else(|| anyhow::anyhow!("zip offset overflow"))?;
        }

        records.push(ZipCentralRecord {
            name_bytes,
            crc32: crc,
            size: size_u32,
            local_header_offset: local_offset,
            is_dir,
        });
    }

    let central_start = u32::try_from(written_offset)
        .map_err(|_| anyhow::anyhow!("zip central directory offset exceeds 4 GiB"))?;
    let mut central_bytes = 0_u64;
    for rec in &records {
        let name_len = rec.name_bytes.len() as u16;
        write_central_directory_header(&mut writer, rec, name_len)?;
        central_bytes += 46 + u64::from(name_len);
    }
    let central_size = u32::try_from(central_bytes)
        .map_err(|_| anyhow::anyhow!("zip central directory exceeds 4 GiB"))?;
    let entry_count = u16::try_from(records.len())
        .map_err(|_| anyhow::anyhow!("zip entry count exceeds 65535"))?;

    write_end_of_central_directory(&mut writer, entry_count, central_size, central_start)?;
    writer.flush()?;
    let final_len = written_offset
        .checked_add(central_bytes)
        .and_then(|v| v.checked_add(22))
        .ok_or_else(|| anyhow::anyhow!("zip total size overflow"))?;
    drop(writer);

    temp_guard.persist_replace(destination_zip)?;
    Ok(final_len)
}

#[cfg(windows)]
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &std::fs::Metadata) -> bool {
    false
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn compute_file_crc32(path: &Path, buffer: &mut [u8]) -> Result<u32> {
    let mut file =
        File::open(path).with_context(|| format!("open {} for CRC32", path.display()))?;
    let mut crc = 0_u32;
    loop {
        let n = file.read(buffer)?;
        if n == 0 {
            break;
        }
        crc = crc32_update(crc, &buffer[..n]);
    }
    Ok(crc)
}

fn write_local_file_header(
    writer: &mut impl Write,
    name_bytes: &[u8],
    name_len: u16,
    crc32: u32,
    size: u32,
) -> Result<()> {
    let mut header = [0_u8; 30];
    header[0..4].copy_from_slice(&0x0403_4b50_u32.to_le_bytes());
    header[4..6].copy_from_slice(&20_u16.to_le_bytes()); // version needed: 2.0
    header[6..8].copy_from_slice(&0x0800_u16.to_le_bytes()); // UTF-8 flag
    header[8..10].copy_from_slice(&0_u16.to_le_bytes()); // STORE
    header[10..12].copy_from_slice(&0_u16.to_le_bytes());
    header[12..14].copy_from_slice(&0x0021_u16.to_le_bytes()); // 1980-01-01
    header[14..18].copy_from_slice(&crc32.to_le_bytes());
    header[18..22].copy_from_slice(&size.to_le_bytes());
    header[22..26].copy_from_slice(&size.to_le_bytes());
    header[26..28].copy_from_slice(&name_len.to_le_bytes());
    header[28..30].copy_from_slice(&0_u16.to_le_bytes());
    writer.write_all(&header)?;
    writer.write_all(name_bytes)?;
    Ok(())
}

fn write_central_directory_header(
    writer: &mut impl Write,
    rec: &ZipCentralRecord,
    name_len: u16,
) -> Result<()> {
    let mut header = [0_u8; 46];
    header[0..4].copy_from_slice(&0x0201_4b50_u32.to_le_bytes());
    header[4..6].copy_from_slice(&20_u16.to_le_bytes()); // version made by
    header[6..8].copy_from_slice(&20_u16.to_le_bytes()); // version needed
    header[8..10].copy_from_slice(&0x0800_u16.to_le_bytes()); // UTF-8 flag
    header[10..12].copy_from_slice(&0_u16.to_le_bytes()); // STORE
    header[12..14].copy_from_slice(&0_u16.to_le_bytes());
    header[14..16].copy_from_slice(&0x0021_u16.to_le_bytes());
    header[16..20].copy_from_slice(&rec.crc32.to_le_bytes());
    header[20..24].copy_from_slice(&rec.size.to_le_bytes());
    header[24..28].copy_from_slice(&rec.size.to_le_bytes());
    header[28..30].copy_from_slice(&name_len.to_le_bytes());
    header[30..32].copy_from_slice(&0_u16.to_le_bytes());
    header[32..34].copy_from_slice(&0_u16.to_le_bytes());
    header[34..36].copy_from_slice(&0_u16.to_le_bytes());
    header[36..38].copy_from_slice(&0_u16.to_le_bytes());
    let ext_attr: u32 = if rec.is_dir { 0x10 } else { 0x20 };
    header[38..42].copy_from_slice(&ext_attr.to_le_bytes());
    header[42..46].copy_from_slice(&rec.local_header_offset.to_le_bytes());
    writer.write_all(&header)?;
    writer.write_all(&rec.name_bytes)?;
    Ok(())
}

fn write_end_of_central_directory(
    writer: &mut impl Write,
    entry_count: u16,
    central_size: u32,
    central_start: u32,
) -> Result<()> {
    let mut eocd = [0_u8; 22];
    eocd[0..4].copy_from_slice(&0x0605_4b50_u32.to_le_bytes());
    eocd[8..10].copy_from_slice(&entry_count.to_le_bytes());
    eocd[10..12].copy_from_slice(&entry_count.to_le_bytes());
    eocd[12..16].copy_from_slice(&central_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&central_start.to_le_bytes());
    writer.write_all(&eocd)?;
    Ok(())
}

pub fn copy_plain_file_verified(source: &Path, destination: &Path) -> Result<u64> {
    let meta = std::fs::symlink_metadata(source)
        .with_context(|| format!("inspect source {}", source.display()))?;
    if !meta.is_file() || meta.file_type().is_symlink() || is_reparse_point(&meta) {
        bail!("source is not a plain regular file: {}", source.display());
    }
    let expected_len = meta.len();
    if expected_len == 0 {
        bail!("source file is empty: {}", source.display());
    }
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut reader = File::open(source)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("create destination {}", destination.display()))?;
    let mut buf = vec![0_u8; 1024 * 1024];
    let mut copied = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        copied += n as u64;
    }
    writer.flush()?;
    drop(writer);
    let actual_len = std::fs::symlink_metadata(destination)?.len();
    if copied != expected_len || actual_len != expected_len {
        let _ = std::fs::remove_file(destination);
        bail!(
            "copied byte mismatch for {}: expected {}, actual {}",
            destination.display(),
            expected_len,
            actual_len
        );
    }
    Ok(actual_len)
}

/// 生成首次登录脚本所需的纯 ASCII PowerShell 部署函数（含真假 D 盘识别、四态落盘、权限放行与快捷方式创建）。
pub fn powershell_custom_deploy_functions() -> &'static str {
    r#"function Test-LrFixedDriveReady([string]$DriveRoot) {
  if ([string]::IsNullOrWhiteSpace($DriveRoot)) { return $false }
  try {
    $root = [System.IO.Path]::GetPathRoot($DriveRoot)
    if ([string]::IsNullOrWhiteSpace($root)) { return $false }
    $info = New-Object System.IO.DriveInfo($root)
    return ($info.IsReady -and ($info.DriveType -eq [System.IO.DriveType]::Fixed))
  } catch {
    return $false
  }
}

function Get-LrSafeSubdirName([string]$Raw, [string]$Fallback) {
  $candidate = if ([string]::IsNullOrWhiteSpace($Raw)) { $Fallback } else { $Raw }
  if ([string]::IsNullOrWhiteSpace($candidate)) { $candidate = 'App' }
  $invalid = [System.IO.Path]::GetInvalidFileNameChars()
  $sb = New-Object System.Text.StringBuilder
  foreach ($ch in $candidate.Trim().ToCharArray()) {
    if ($invalid -contains $ch) { [void]$sb.Append('_') } else { [void]$sb.Append($ch) }
  }
  $clean = $sb.ToString().Trim().Trim('.')
  if ([string]::IsNullOrWhiteSpace($clean)) { return 'App' }
  return $clean
}

function Resolve-LrTargetAppDirectory($Entry, [string]$SystemVolumeRoot, [string]$LogPath) {
  $spec = $Entry.custom_spec
  $rawSubdir = if ($null -ne $spec -and -not [string]::IsNullOrWhiteSpace([string]$spec.install_subdir)) {
    [string]$spec.install_subdir
  } elseif (-not [string]::IsNullOrWhiteSpace([string]$Entry.name)) {
    [string]$Entry.name
  } else {
    [string]$Entry.id
  }
  $subdir = Get-LrSafeSubdirName $rawSubdir ([string]$Entry.id)
  $defaultCBase = [System.IO.Path]::Combine($SystemVolumeRoot, 'Program Files')

  if ($null -ne $spec -and -not [string]::IsNullOrWhiteSpace([string]$spec.override_install_dir)) {
    $overridePath = ([string]$spec.override_install_dir).Trim()
    if (Test-LrFixedDriveReady $overridePath) {
      return $overridePath
    }
    [System.IO.File]::AppendAllText($LogPath, ("Custom location fallback to C: override drive not fixed/ready path={0}`r`n" -f $overridePath))
    return [System.IO.Path]::Combine($defaultCBase, $subdir)
  }

  $pref = if ($null -ne $spec -and $null -ne $spec.location_policy -and -not [string]::IsNullOrWhiteSpace([string]$spec.location_policy.preference)) {
    [string]$spec.location_policy.preference
  } else {
    'prefer_d_drive'
  }

  $baseDir = $defaultCBase
  if ($pref -eq 'force_c_drive') {
    $baseDir = $defaultCBase
  } elseif ($pref -eq 'custom_path') {
    $customDir = if ($null -ne $spec.location_policy.custom_directory) { ([string]$spec.location_policy.custom_directory).Trim() } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($customDir) -and (Test-LrFixedDriveReady $customDir)) {
      $baseDir = $customDir
    } else {
      [System.IO.File]::AppendAllText($LogPath, ("Custom location fallback to C: custom drive unavailable path={0}`r`n" -f $customDir))
      $baseDir = $defaultCBase
    }
  } else {
    if (Test-LrFixedDriveReady 'D:\') {
      $baseDir = 'D:\Program Files'
    } else {
      [System.IO.File]::AppendAllText($LogPath, "Target D: fixed drive not detected; falling back to system Program Files`r`n")
      $baseDir = $defaultCBase
    }
  }
  return [System.IO.Path]::Combine($baseDir, $subdir)
}

function Grant-LrPortableDirectoryModifyAccess([string]$AppDir, [string]$LogPath) {
  $icacls = [System.IO.Path]::Combine($env:SystemRoot, 'System32', 'icacls.exe')
  if (-not [System.IO.File]::Exists($icacls)) { return }
  $ec = Invoke-LrBoundedProcess $icacls @($AppDir, '/grant', '*S-1-5-32-545:(OI)(CI)M', '/T', '/C', '/Q') 60000 'Portable ACL grant'
  if ($ec -ne 0) {
    [System.IO.File]::AppendAllText($LogPath, ("Portable ACL grant warning dir={0} exit={1}`r`n" -f $AppDir, $ec))
  }
}

function Find-LrPrimaryExecutable([string]$AppDir, $Spec) {
  if ($null -ne $Spec -and -not [string]::IsNullOrWhiteSpace([string]$Spec.shortcut_target_rel)) {
    $rel = ([string]$Spec.shortcut_target_rel).Trim().TrimStart('\', '/')
    $explicit = [System.IO.Path]::Combine($AppDir, $rel)
    $fullApp = [System.IO.Path]::GetFullPath($AppDir)
    $fullTarget = [System.IO.Path]::GetFullPath($explicit)
    if ($fullTarget.StartsWith($fullApp, [System.StringComparison]::OrdinalIgnoreCase) -and [System.IO.File]::Exists($fullTarget)) {
      return $fullTarget
    }
  }
  $candidates = @(Get-ChildItem -LiteralPath $AppDir -Filter '*.exe' -File -Recurse -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -notmatch '(?i)^(unins|uninstall|crash|update|updater|7z|7za|elevate|helper|vc_redist|dxsetup)'
  })
  if ($candidates.Count -eq 0) {
    $candidates = @(Get-ChildItem -LiteralPath $AppDir -Filter '*.exe' -File -Recurse -ErrorAction SilentlyContinue)
  }
  if ($candidates.Count -eq 0) { return $null }
  $baseLen = $AppDir.TrimEnd('\').Length
  $best = $candidates | Sort-Object @{ Expression = { ($_.FullName.Substring($baseLen).Split('\').Count) }; Ascending = $true }, @{ Expression = { $_.Length }; Descending = $true } | Select-Object -First 1
  return $best.FullName
}

function New-LrShortcut([string]$ShortcutPath, [string]$TargetExe, [string]$LogPath) {
  try {
    $parent = [System.IO.Path]::GetDirectoryName($ShortcutPath)
    if (-not [string]::IsNullOrWhiteSpace($parent)) {
      [void][System.IO.Directory]::CreateDirectory($parent)
    }
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($ShortcutPath)
    $lnk.TargetPath = $TargetExe
    $lnk.WorkingDirectory = [System.IO.Path]::GetDirectoryName($TargetExe)
    $lnk.IconLocation = ($TargetExe + ',0')
    $lnk.Save()
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($lnk)
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
  } catch {
    [System.IO.File]::AppendAllText($LogPath, ("Shortcut creation warning path={0} detail={1}`r`n" -f $ShortcutPath, $_.Exception.Message))
  }
}

function Get-LrExeInstallerFramework([string]$ExePath) {
  $fw = 'none'
  try {
    $fs = [System.IO.File]::OpenRead($ExePath)
    try {
      $bufSize = 524288
      $headBytes = New-Object byte[] ([int][Math]::Min($fs.Length, [long]$bufSize))
      $readHead = $fs.Read($headBytes, 0, $headBytes.Length)
      $text = [System.Text.Encoding]::ASCII.GetString($headBytes, 0, $readHead)
      if ($fs.Length -gt $bufSize) {
        $tailStart = [Math]::Max([long]$readHead, $fs.Length - [long]$bufSize)
        [void]$fs.Seek($tailStart, [System.IO.SeekOrigin]::Begin)
        $tailBytes = New-Object byte[] ([int]($fs.Length - $tailStart))
        $readTail = $fs.Read($tailBytes, 0, $tailBytes.Length)
        $text = $text + "`n" + [System.Text.Encoding]::ASCII.GetString($tailBytes, 0, $readTail)
      }
      if ($text.IndexOf('Inno Setup', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        return 'inno_setup'
      }
      if ($text.IndexOf('Nullsoft.NSIS', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $text.IndexOf('NullsoftInst', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        return 'nsis'
      }
      if ($text.IndexOf('WixBurn', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        return 'wix_burn'
      }
      if ($text.IndexOf('InstallShield', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        return 'installshield'
      }
    } finally {
      $fs.Dispose()
    }
  } catch {}
  $fileName = [System.IO.Path]::GetFileNameWithoutExtension($ExePath)
  if ($fileName -match '(?i)(setup|install|installer)') {
    return 'generic_setup'
  }
  return $fw
}

function Split-LrSilentArgs([string]$RawArgs) {
  $result = New-Object 'System.Collections.Generic.List[string]'
  if ([string]::IsNullOrWhiteSpace($RawArgs)) { return @() }
  $sb = New-Object System.Text.StringBuilder
  $inQuotes = $false
  for ($i = 0; $i -lt $RawArgs.Length; $i++) {
    $ch = $RawArgs[$i]
    if ($ch -eq '"') {
      $inQuotes = -not $inQuotes
      [void]$sb.Append($ch)
    } elseif ([char]::IsWhiteSpace($ch) -and -not $inQuotes) {
      if ($sb.Length -gt 0) {
        $result.Add($sb.ToString())
        [void]$sb.Clear()
      }
    } else {
      [void]$sb.Append($ch)
    }
  }
  if ($sb.Length -gt 0) { $result.Add($sb.ToString()) }
  return @($result.ToArray())
}

function Invoke-LrDetectedInstaller($Entry, [string]$InstallerFile, [string]$Framework, [string]$AppDir, [string]$LogPath) {
  $spec = $Entry.custom_spec
  $customArgs = if ($null -ne $spec -and -not [string]::IsNullOrWhiteSpace([string]$spec.custom_silent_args)) {
    ([string]$spec.custom_silent_args).Trim()
  } else {
    ''
  }
  $program = $InstallerFile
  $argsList = New-Object 'System.Collections.Generic.List[string]'

  if ($Framework -eq 'msi' -or $InstallerFile -match '(?i)\.msi$') {
    $program = [System.IO.Path]::Combine($env:SystemRoot, 'System32', 'msiexec.exe')
    $argsList.Add('/i')
    $argsList.Add(('"' + $InstallerFile + '"'))
    if (-not [string]::IsNullOrWhiteSpace($customArgs)) {
      foreach ($tok in (Split-LrSilentArgs $customArgs)) { $argsList.Add($tok) }
    } else {
      $argsList.Add('/qn')
      $argsList.Add('/norestart')
    }
    if (-not [string]::IsNullOrWhiteSpace($AppDir)) {
      $hasDir = ($argsList | Where-Object { $_ -match '(?i)^INSTALLDIR=' }).Count -gt 0
      if (-not $hasDir) { $argsList.Add(('INSTALLDIR="' + $AppDir + '"')) }
    }
  } else {
    if (-not [string]::IsNullOrWhiteSpace($customArgs)) {
      foreach ($tok in (Split-LrSilentArgs $customArgs)) {
        $expanded = if ($tok.Contains('{install_dir}')) { $tok.Replace('{install_dir}', $AppDir) } else { $tok }
        $argsList.Add($expanded)
      }
    } elseif ($Framework -eq 'inno_setup') {
      $argsList.Add('/VERYSILENT')
      $argsList.Add('/SUPPRESSMSGBOXES')
      $argsList.Add('/NORESTART')
      $argsList.Add('/SP-')
    } elseif ($Framework -eq 'nsis') {
      $argsList.Add('/S')
    } elseif ($Framework -eq 'wix_burn') {
      $argsList.Add('/quiet')
      $argsList.Add('/norestart')
    } elseif ($Framework -eq 'installshield') {
      $argsList.Add('/s')
      $argsList.Add('/v"/qn /norestart"')
    } else {
      $argsList.Add('/S')
    }

    if (-not [string]::IsNullOrWhiteSpace($AppDir)) {
      $hasExplicitDir = ($argsList | Where-Object { $_ -match '(?i)^(/DIR=|INSTALLDIR=|/D=)' }).Count -gt 0
      if (-not $hasExplicitDir) {
        if ($Framework -eq 'inno_setup') {
          $argsList.Add(('/DIR="' + $AppDir + '"'))
        } elseif ($Framework -eq 'nsis') {
          $argsList.Add(('/D=' + $AppDir))
        }
      }
    }
  }

  [System.IO.File]::AppendAllText($LogPath, ("Smart installer: starting id={0} fw={1} file={2}`r`n" -f $Entry.id, $Framework, $InstallerFile))
  $ec = Invoke-LrBoundedProcess $program ($argsList.ToArray()) 1800000 ('Smart installer ' + [string]$Entry.id)
  if (@(0, 1641, 3010) -notcontains $ec) {
    throw ('smart installer exit code {0}' -f $ec)
  }
  [System.IO.File]::AppendAllText($LogPath, ("Smart installer: completed id={0} fw={1} exit={2}`r`n" -f $Entry.id, $Framework, $ec))
}

function Deploy-LrPortableEntry($Entry, [string]$PayloadFile, [string]$ScriptsDirectory, [string]$SystemVolumeRoot, [string]$LogPath) {
  $spec = $Entry.custom_spec
  if ($null -eq $spec) { throw 'portable entry missing custom_spec' }
  $kind = [string]$spec.deploy_kind
  $appDir = Resolve-LrTargetAppDirectory $Entry $SystemVolumeRoot $LogPath
  $parentDir = [System.IO.Path]::GetDirectoryName($appDir)
  if (-not [string]::IsNullOrWhiteSpace($parentDir)) {
    [void][System.IO.Directory]::CreateDirectory($parentDir)
  }

  $stageDir = ($appDir + '.lr_stage_' + [guid]::NewGuid().ToString('N'))
  $backupDir = ($appDir + '.lr_bak_' + [guid]::NewGuid().ToString('N'))
  $tempExtract = $null
  $effectiveKind = $kind
  try {
    [void][System.IO.Directory]::CreateDirectory($stageDir)
    if ($effectiveKind -eq 'smart_auto') {
      if ($PayloadFile -match '(?i)\.msi$') {
        Invoke-LrDetectedInstaller $Entry $PayloadFile 'msi' $appDir $LogPath
        return
      } elseif ($PayloadFile -match '(?i)\.exe$') {
        $detectedFw = Get-LrExeInstallerFramework $PayloadFile
        if ($detectedFw -ne 'none') {
          Invoke-LrDetectedInstaller $Entry $PayloadFile $detectedFw $appDir $LogPath
          return
        }
        $effectiveKind = 'single_exe_portable'
      } else {
        $effectiveKind = 'archive_portable'
      }
    }
    if ($effectiveKind -eq 'single_exe_portable') {
      $exeName = if (-not [string]::IsNullOrWhiteSpace([string]$spec.shortcut_target_rel)) {
        [System.IO.Path]::GetFileName(([string]$spec.shortcut_target_rel).Trim())
      } else {
        [System.IO.Path]::GetFileName($PayloadFile)
      }
      if ([string]::IsNullOrWhiteSpace($exeName)) { $exeName = [string]$Entry.filename }
      $destExe = [System.IO.Path]::Combine($stageDir, $exeName)
      [System.IO.File]::Copy($PayloadFile, $destExe, $true)
    } elseif ($effectiveKind -eq 'archive_portable' -or $effectiveKind -eq 'folder_portable') {
      $tempExtract = [System.IO.Path]::Combine($ScriptsDirectory, ('lr_extract_' + [guid]::NewGuid().ToString('N')))
      [void][System.IO.Directory]::CreateDirectory($tempExtract)
      $sevenZip = [System.IO.Path]::Combine($ScriptsDirectory, 'Tools', '7z', '7z.exe')
      if ([System.IO.File]::Exists($sevenZip)) {
        $ec = Invoke-LrBoundedProcess $sevenZip @('x', $PayloadFile, ('-o' + $tempExtract), '-y') 600000 '7z portable extract'
        if ($ec -ne 0) { throw ('7z extract failed with exit code {0}' -f $ec) }
      } elseif ($PayloadFile -match '(?i)\.zip$') {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($PayloadFile, $tempExtract)
      } else {
        throw '7z extractor is unavailable for non-zip archive'
      }
      $payloadRoot = $tempExtract
      for ($peel = 0; $peel -lt 4; $peel++) {
        $topFiles = @(Get-ChildItem -LiteralPath $payloadRoot -File -Force)
        $topDirs = @(Get-ChildItem -LiteralPath $payloadRoot -Directory -Force)
        if ($topFiles.Count -eq 0 -and $topDirs.Count -eq 1) {
          $payloadRoot = $topDirs[0].FullName
        } else {
          break
        }
      }
      if ($kind -eq 'smart_auto') {
        $topFiles = @(Get-ChildItem -LiteralPath $payloadRoot -File -Force)
        $topDirs = @(Get-ChildItem -LiteralPath $payloadRoot -Directory -Force)
        $allDlls = @(Get-ChildItem -LiteralPath $payloadRoot -Filter '*.dll' -File -Recurse -ErrorAction SilentlyContinue)
        if ($allDlls.Count -eq 0 -and $topDirs.Count -eq 0) {
          $msiList = @($topFiles | Where-Object { $_.Extension -ieq '.msi' })
          if ($msiList.Count -eq 1) {
            Invoke-LrDetectedInstaller $Entry $msiList[0].FullName 'msi' $appDir $LogPath
            return
          }
          $exeList = @($topFiles | Where-Object { $_.Extension -ieq '.exe' })
          if ($exeList.Count -eq 1) {
            $detectedFw = Get-LrExeInstallerFramework $exeList[0].FullName
            if ($detectedFw -ne 'none') {
              Invoke-LrDetectedInstaller $Entry $exeList[0].FullName $detectedFw $appDir $LogPath
              return
            }
          }
        }
      }
      Get-ChildItem -LiteralPath $payloadRoot -Force | ForEach-Object {
        Move-Item -LiteralPath $_.FullName -Destination ([System.IO.Path]::Combine($stageDir, $_.Name)) -Force
      }
    } else {
      throw ('unsupported portable deploy kind: {0}' -f $kind)
    }

    $movedExisting = $false
    if ([System.IO.Directory]::Exists($appDir)) {
      [System.IO.Directory]::Move($appDir, $backupDir)
      $movedExisting = $true
    }
    try {
      [System.IO.Directory]::Move($stageDir, $appDir)
      if ($movedExisting -and [System.IO.Directory]::Exists($backupDir)) {
        [System.IO.Directory]::Delete($backupDir, $true)
      }
    } catch {
      if ($movedExisting -and -not [System.IO.Directory]::Exists($appDir) -and [System.IO.Directory]::Exists($backupDir)) {
        try { [System.IO.Directory]::Move($backupDir, $appDir) } catch {}
      }
      throw
    }

    Grant-LrPortableDirectoryModifyAccess $appDir $LogPath

    if (-not [string]::IsNullOrWhiteSpace([string]$spec.optional_reg_rel)) {
      $regRel = ([string]$spec.optional_reg_rel).Trim().TrimStart('\', '/')
      $regPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($appDir, $regRel))
      $fullApp = [System.IO.Path]::GetFullPath($appDir)
      if ($regPath.StartsWith($fullApp, [System.StringComparison]::OrdinalIgnoreCase) -and [System.IO.File]::Exists($regPath)) {
        $regExe = [System.IO.Path]::Combine($env:SystemRoot, 'System32', 'reg.exe')
        if ([System.IO.File]::Exists($regExe)) {
          $ec = Invoke-LrBoundedProcess $regExe @('import', $regPath) 60000 'Portable reg import'
          if ($ec -ne 0) {
            [System.IO.File]::AppendAllText($LogPath, ("Portable reg import warning file={0} exit={1}`r`n" -f $regPath, $ec))
          }
        }
      }
    }

    $targetExe = Find-LrPrimaryExecutable $appDir $spec
    if (-not [string]::IsNullOrWhiteSpace($targetExe)) {
      $rawShortcutName = if (-not [string]::IsNullOrWhiteSpace([string]$spec.shortcut_name)) {
        [string]$spec.shortcut_name
      } elseif (-not [string]::IsNullOrWhiteSpace([string]$Entry.name)) {
        [string]$Entry.name
      } else {
        [System.IO.Path]::GetFileNameWithoutExtension($targetExe)
      }
      $shortcutName = Get-LrSafeSubdirName $rawShortcutName 'App'
      $createDesktop = if ($null -eq $spec.create_desktop_shortcut) { $true } else { [bool]$spec.create_desktop_shortcut }
      $createStart = if ($null -eq $spec.create_start_menu_shortcut) { $true } else { [bool]$spec.create_start_menu_shortcut }
      if ($createDesktop) {
        $desktopDir = [Environment]::GetFolderPath('CommonDesktopDirectory')
        if (-not [string]::IsNullOrWhiteSpace($desktopDir)) {
          New-LrShortcut ([System.IO.Path]::Combine($desktopDir, ($shortcutName + '.lnk'))) $targetExe $LogPath
        }
      }
      if ($createStart) {
        $programsDir = [Environment]::GetFolderPath('CommonPrograms')
        if (-not [string]::IsNullOrWhiteSpace($programsDir)) {
          New-LrShortcut ([System.IO.Path]::Combine($programsDir, ($shortcutName + '.lnk'))) $targetExe $LogPath
        }
      }
    } else {
      [System.IO.File]::AppendAllText($LogPath, ("Portable deploy warning id={0} no target executable found in {1}`r`n" -f $Entry.id, $appDir))
    }
    [System.IO.File]::AppendAllText($LogPath, ("Portable software: deployed id={0} kind={1} dir={2}`r`n" -f $Entry.id, $kind, $appDir))
  } finally {
    if ($null -ne $tempExtract -and [System.IO.Directory]::Exists($tempExtract)) {
      try { [System.IO.Directory]::Delete($tempExtract, $true) } catch {}
    }
    if ([System.IO.Directory]::Exists($stageDir)) {
      try { [System.IO.Directory]::Delete($stageDir, $true) } catch {}
    }
  }
}
"#
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped_temp_file::ScopedTempDir;

    #[test]
    fn location_config_validates_c_d_and_custom_paths() {
        assert!(SoftwareInstallLocationConfig {
            preference: InstallDrivePreference::PreferDDrive,
            custom_directory: String::new(),
        }
        .validate()
        .is_ok());

        assert!(SoftwareInstallLocationConfig {
            preference: InstallDrivePreference::CustomPath,
            custom_directory: r"E:\MyApps\Tools".to_owned(),
        }
        .validate()
        .is_ok());

        for bad in [
            "",
            r"D:\",
            r"C:\Windows\System32",
            r"C:\LetRecovery_Scripts\apps",
            r"D:\Apps\..\Evil",
            "relative\\path",
        ] {
            assert!(
                SoftwareInstallLocationConfig {
                    preference: InstallDrivePreference::CustomPath,
                    custom_directory: bad.to_owned(),
                }
                .validate()
                .is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn pack_directory_to_store_zip_writes_valid_utf8_pkzip_entries() {
        let temp = ScopedTempDir::create_in(&std::env::temp_dir(), "lr-store-zip").unwrap();
        let src = temp.path().join("src");
        std::fs::create_dir_all(src.join("测试工具")).unwrap();
        std::fs::write(src.join("测试工具").join("主程序.exe"), b"MZ-PAYLOAD").unwrap();
        std::fs::write(src.join("readme.txt"), b"hello zip").unwrap();

        let dest = temp.path().join("packed.lrdir.zip");
        let size = pack_directory_to_store_zip(&src, &dest).unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        assert_eq!(size as usize, bytes.len());
        assert_eq!(&bytes[0..4], &0x0403_4b50_u32.to_le_bytes());
        assert!(bytes.windows(10).any(|w| w == b"MZ-PAYLOAD"));
        assert!(bytes.windows(9).any(|w| w == b"hello zip"));
        let entry_name = "测试工具/主程序.exe".as_bytes();
        assert!(bytes.windows(entry_name.len()).any(|w| w == entry_name));
    }

    #[test]
    fn infers_remote_installer_framework_hints() {
        assert_eq!(
            infer_remote_installer_framework("node.msi", r#"msiexec.exe /i "{installer}" /qn"#),
            InstallerFrameworkHint::Msi
        );
        assert_eq!(
            infer_remote_installer_framework(
                "vscode.exe",
                r#""{installer}" /VERYSILENT /NORESTART"#
            ),
            InstallerFrameworkHint::InnoSetup
        );
        assert_eq!(
            infer_remote_installer_framework("7z.exe", r#""{installer}" /S"#),
            InstallerFrameworkHint::Nsis
        );
        assert_eq!(
            infer_remote_installer_framework("anydesk.exe", r#""{installer}" --silent"#),
            InstallerFrameworkHint::Generic
        );
    }

    #[test]
    fn powershell_custom_deploy_functions_are_pure_ascii() {
        assert!(powershell_custom_deploy_functions()
            .bytes()
            .all(|byte| byte.is_ascii()));
    }

    #[test]
    fn smart_auto_and_source_kind_serialize_and_validate() {
        let spec = CustomPackageSpec {
            is_local: false,
            source_kind: CustomSourceKind::Lanzou,
            extraction_code: "6688".to_owned(),
            custom_silent_args: "/VERYSILENT /NORESTART".to_owned(),
            deploy_kind: CustomDeployKind::SmartAuto,
            ..CustomPackageSpec::default()
        };
        assert!(validate_custom_package_spec(&spec).is_ok());
        let json = serde_json::to_string(&spec).unwrap();
        let parsed: CustomPackageSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, spec);

        let bad_code = CustomPackageSpec {
            extraction_code: "bad\ncode".to_owned(),
            ..CustomPackageSpec::default()
        };
        assert!(validate_custom_package_spec(&bad_code).is_err());
    }
}
