//! 本文件核心作用：扫描 custom_apps 本地四态软件仓库、嗅探安装器静默参数、生成目录分类并暂存本地软件包载荷。

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use lr_core::custom_software_deploy::{
    copy_plain_file_verified, infer_remote_installer_framework, pack_directory_to_store_zip,
    sanitize_subdir_name, CustomDeployKind, CustomPackageSpec, InstallerFrameworkHint,
    SoftwareInstallLocationConfig,
};
use lr_core::software_install::{SelectedSoftwarePackage, PORTABLE_SENTINEL_COMMAND};

use crate::download::config::{OnlineSoftware, SoftwareCategory};

pub const CUSTOM_APPS_DIR_NAME: &str = "custom_apps";

#[derive(Debug, Deserialize)]
struct LocalCatalogFile {
    #[serde(default)]
    categories: Vec<LocalCatalogCategory>,
    #[serde(default)]
    items: Vec<LocalCatalogItem>,
}

#[derive(Debug, Deserialize)]
struct LocalCatalogCategory {
    #[serde(default)]
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    items: Vec<LocalCatalogItem>,
}

#[derive(Debug, Deserialize)]
struct LocalCatalogItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    category: String,
    local_relative_path: String,
    #[serde(default)]
    deploy_kind: Option<CustomDeployKind>,
    #[serde(default)]
    silent_command: Option<String>,
    #[serde(default)]
    installer_framework: Option<InstallerFrameworkHint>,
    #[serde(default)]
    install_subdir: String,
    #[serde(default)]
    override_install_dir: String,
    #[serde(default)]
    shortcut_target_rel: String,
    #[serde(default)]
    shortcut_name: String,
    #[serde(default = "default_true")]
    create_desktop_shortcut: bool,
    #[serde(default = "default_true")]
    create_start_menu_shortcut: bool,
    #[serde(default)]
    optional_reg_rel: String,
}

fn default_true() -> bool {
    true
}

pub fn executable_custom_apps_root() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    Some(dir.join(CUSTOM_APPS_DIR_NAME))
}

pub fn scan_executable_custom_apps() -> Vec<SoftwareCategory> {
    let Some(root) = executable_custom_apps_root() else {
        return Vec::new();
    };
    if !root.is_dir() {
        return Vec::new();
    }
    scan_local_software_categories(&root)
}

pub fn scan_local_software_categories(root: &Path) -> Vec<SoftwareCategory> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut categories = Vec::new();
    let mut overridden_paths = BTreeSet::new();
    let mut used_ids = BTreeSet::new();
    let mut used_filenames = BTreeSet::new();

    let catalog_path = root.join("catalog.json");
    if catalog_path.is_file() {
        match read_catalog_file(
            root,
            &catalog_path,
            &mut overridden_paths,
            &mut used_ids,
            &mut used_filenames,
        ) {
            Ok(parsed) => categories.extend(parsed),
            Err(error) => {
                log::warn!(
                    "[LOCAL_CATALOG] 解析 {} 失败，将回退自动扫描: {error:#}",
                    catalog_path.display()
                );
            }
        }
    }

    let auto_specs = [
        (
            "local-installers",
            "本地安装型软件",
            "自动嗅探静默参数的本地 .exe / .msi 安装包",
            &["安装类", "installers"][..],
            CustomDeployKind::Installer,
        ),
        (
            "local-archives",
            "本地压缩便携软件",
            "自动解压到目标 Program Files 并创建桌面快捷方式",
            &["解压便携类", "archives"][..],
            CustomDeployKind::ArchivePortable,
        ),
        (
            "local-single-exe",
            "本地单文件工具",
            "自动归档到独立子目录并创建桌面快捷方式",
            &["单文件工具", "single_exe"][..],
            CustomDeployKind::SingleExePortable,
        ),
        (
            "local-folders",
            "本地免安装目录",
            "整目录打包带入新系统并自动创建快捷方式",
            &["免安装目录", "folders"][..],
            CustomDeployKind::FolderPortable,
        ),
    ];

    for (cat_id, cat_name, cat_desc, folder_aliases, kind) in auto_specs {
        let mut items = Vec::new();
        for alias in folder_aliases {
            let folder = root.join(alias);
            if !folder.is_dir() {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&folder) else {
                continue;
            };
            let mut sorted_paths: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok().map(|e| e.path()))
                .collect();
            sorted_paths.sort();

            for path in sorted_paths {
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                    continue;
                }
                let Ok(rel) = path.strip_prefix(root) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().replace('/', "\\");
                if overridden_paths.contains(&rel_str.to_ascii_lowercase()) {
                    continue;
                }
                if let Some(software) = build_auto_software_entry(
                    &path,
                    &rel_str,
                    &meta,
                    kind,
                    &mut used_ids,
                    &mut used_filenames,
                ) {
                    items.push(software);
                }
            }
        }
        if !items.is_empty() {
            categories.push(SoftwareCategory {
                id: cat_id.to_owned(),
                name: cat_name.to_owned(),
                description: cat_desc.to_owned(),
                items,
            });
        }
    }

    categories
}

fn read_catalog_file(
    root: &Path,
    catalog_path: &Path,
    overridden_paths: &mut BTreeSet<String>,
    used_ids: &mut BTreeSet<String>,
    used_filenames: &mut BTreeSet<String>,
) -> Result<Vec<SoftwareCategory>> {
    let raw = std::fs::read_to_string(catalog_path)
        .with_context(|| format!("read {}", catalog_path.display()))?;
    let parsed: LocalCatalogFile =
        serde_json::from_str(&raw).with_context(|| format!("parse {}", catalog_path.display()))?;
    let mut categories = Vec::new();

    for (idx, category) in parsed.categories.into_iter().enumerate() {
        let cat_id = if category.id.trim().is_empty() {
            format!("local-custom-{idx}")
        } else {
            category.id.trim().to_owned()
        };
        let mut items = Vec::new();
        for item in category.items {
            if let Some(software) =
                build_catalog_item(root, item, overridden_paths, used_ids, used_filenames)
            {
                items.push(software);
            }
        }
        if !items.is_empty() {
            categories.push(SoftwareCategory {
                id: cat_id,
                name: category.name,
                description: category.description,
                items,
            });
        }
    }

    if !parsed.items.is_empty() {
        let mut grouped: Vec<(String, Vec<OnlineSoftware>)> = Vec::new();
        for item in parsed.items {
            let group_name = if item.category.trim().is_empty() {
                "本地定制清单".to_owned()
            } else {
                item.category.trim().to_owned()
            };
            if let Some(software) =
                build_catalog_item(root, item, overridden_paths, used_ids, used_filenames)
            {
                if let Some((_, list)) = grouped.iter_mut().find(|(n, _)| n == &group_name) {
                    list.push(software);
                } else {
                    grouped.push((group_name, vec![software]));
                }
            }
        }
        for (idx, (name, items)) in grouped.into_iter().enumerate() {
            categories.push(SoftwareCategory {
                id: format!("local-manifest-{idx}"),
                name,
                description: "由 custom_apps\\catalog.json 定义的本地软件包".to_owned(),
                items,
            });
        }
    }

    Ok(categories)
}

fn build_catalog_item(
    root: &Path,
    item: LocalCatalogItem,
    overridden_paths: &mut BTreeSet<String>,
    used_ids: &mut BTreeSet<String>,
    used_filenames: &mut BTreeSet<String>,
) -> Option<OnlineSoftware> {
    let rel_norm = item.local_relative_path.trim().replace('/', "\\");
    let source = resolve_safe_local_subpath(root, &rel_norm).ok()?;
    let meta = std::fs::symlink_metadata(&source).ok()?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        return None;
    }

    let kind = item.deploy_kind.unwrap_or_else(|| {
        if meta.is_dir() {
            CustomDeployKind::FolderPortable
        } else {
            infer_kind_from_extension(&source)
        }
    });

    if kind == CustomDeployKind::FolderPortable && !meta.is_dir() {
        return None;
    }
    if kind != CustomDeployKind::FolderPortable && !meta.is_file() {
        return None;
    }

    overridden_paths.insert(rel_norm.to_ascii_lowercase());

    let display_name = if item.name.trim().is_empty() {
        source
            .file_stem()
            .or_else(|| source.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("LocalApp")
            .to_owned()
    } else {
        item.name.trim().to_owned()
    };

    let id = allocate_unique_id(&item.id, &rel_norm, used_ids);
    let (staged_filename, silent_command, framework, default_desc, default_shortcut_target) =
        describe_kind_payload(
            &source,
            &id,
            kind,
            item.silent_command.as_deref(),
            item.installer_framework,
        );

    let staged_filename = allocate_unique_filename(&staged_filename, &id, used_filenames);
    let subdir = if item.install_subdir.trim().is_empty() {
        sanitize_subdir_name(&display_name, &id)
    } else {
        sanitize_subdir_name(item.install_subdir.trim(), &id)
    };
    let shortcut_target_rel = if item.shortcut_target_rel.trim().is_empty() {
        default_shortcut_target
    } else {
        item.shortcut_target_rel.trim().to_owned()
    };
    let shortcut_name = if item.shortcut_name.trim().is_empty() {
        display_name.clone()
    } else {
        item.shortcut_name.trim().to_owned()
    };
    let description = if item.description.trim().is_empty() {
        default_desc
    } else {
        item.description.trim().to_owned()
    };
    let size_text = if meta.is_dir() {
        format_human_size(directory_payload_bytes(&source))
    } else {
        format_human_size(meta.len())
    };

    Some(OnlineSoftware {
        id: id.clone(),
        name: display_name,
        description,
        update_date: String::new(),
        file_size: size_text,
        version: None,
        icon_url: None,
        download_url: format!("lrlocal://package/{id}"),
        download_url_x86: None,
        download_url_nt5: None,
        filename: staged_filename,
        silent_command: Some(silent_command),
        requires_admin: true,
        vm_tools: false,
        md5: None,
        sha256: None,
        md5_x86: None,
        sha256_x86: None,
        md5_nt5: None,
        sha256_nt5: None,
        custom_spec: Some(CustomPackageSpec {
            is_local: true,
            local_relative_path: rel_norm,
            deploy_kind: kind,
            installer_framework: framework,
            install_subdir: subdir,
            override_install_dir: item.override_install_dir.trim().to_owned(),
            shortcut_target_rel,
            shortcut_name,
            create_desktop_shortcut: item.create_desktop_shortcut,
            create_start_menu_shortcut: item.create_start_menu_shortcut,
            optional_reg_rel: item.optional_reg_rel.trim().to_owned(),
            location_policy: SoftwareInstallLocationConfig::default(),
        }),
    })
}

fn build_auto_software_entry(
    path: &Path,
    rel_str: &str,
    meta: &std::fs::Metadata,
    kind: CustomDeployKind,
    used_ids: &mut BTreeSet<String>,
    used_filenames: &mut BTreeSet<String>,
) -> Option<OnlineSoftware> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match kind {
        CustomDeployKind::Installer => {
            if !meta.is_file() || meta.len() == 0 || !matches!(ext.as_str(), "exe" | "msi") {
                return None;
            }
        }
        CustomDeployKind::ArchivePortable => {
            if !meta.is_file() || meta.len() == 0 || !matches!(ext.as_str(), "7z" | "zip" | "rar") {
                return None;
            }
        }
        CustomDeployKind::SingleExePortable => {
            if !meta.is_file() || meta.len() == 0 || ext != "exe" {
                return None;
            }
        }
        CustomDeployKind::FolderPortable => {
            if !meta.is_dir() || !directory_contains_executable(path) {
                return None;
            }
        }
    }

    let display_name = path
        .file_stem()
        .or_else(|| path.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("LocalApp")
        .to_owned();
    let id = allocate_unique_id("", rel_str, used_ids);
    let (staged_filename, silent_command, framework, description, default_shortcut_target) =
        describe_kind_payload(path, &id, kind, None, None);
    let staged_filename = allocate_unique_filename(&staged_filename, &id, used_filenames);
    let subdir = sanitize_subdir_name(&display_name, &id);
    let size_text = if meta.is_dir() {
        format_human_size(directory_payload_bytes(path))
    } else {
        format_human_size(meta.len())
    };

    Some(OnlineSoftware {
        id: id.clone(),
        name: display_name.clone(),
        description,
        update_date: String::new(),
        file_size: size_text,
        version: None,
        icon_url: None,
        download_url: format!("lrlocal://package/{id}"),
        download_url_x86: None,
        download_url_nt5: None,
        filename: staged_filename,
        silent_command: Some(silent_command),
        requires_admin: true,
        vm_tools: false,
        md5: None,
        sha256: None,
        md5_x86: None,
        sha256_x86: None,
        md5_nt5: None,
        sha256_nt5: None,
        custom_spec: Some(CustomPackageSpec {
            is_local: true,
            local_relative_path: rel_str.to_owned(),
            deploy_kind: kind,
            installer_framework: framework,
            install_subdir: subdir,
            override_install_dir: String::new(),
            shortcut_target_rel: default_shortcut_target,
            shortcut_name: display_name,
            create_desktop_shortcut: true,
            create_start_menu_shortcut: true,
            optional_reg_rel: String::new(),
            location_policy: SoftwareInstallLocationConfig::default(),
        }),
    })
}

fn describe_kind_payload(
    source: &Path,
    id: &str,
    kind: CustomDeployKind,
    explicit_silent: Option<&str>,
    explicit_framework: Option<InstallerFrameworkHint>,
) -> (String, String, InstallerFrameworkHint, String, String) {
    let ext = source
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "bin".to_owned());

    match kind {
        CustomDeployKind::Installer => {
            let (detected_fw, detected_cmd, fw_label) = detect_installer_signature(source);
            let framework = explicit_framework.unwrap_or(detected_fw);
            let cmd = explicit_silent
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or(detected_cmd);
            let staged_name = format!("{id}.{ext}");
            (
                staged_name,
                cmd,
                framework,
                format!("本地安装器 ({fw_label})"),
                String::new(),
            )
        }
        CustomDeployKind::ArchivePortable => (
            format!("{id}.{ext}"),
            PORTABLE_SENTINEL_COMMAND.to_owned(),
            InstallerFrameworkHint::Generic,
            "本地压缩便携版 (自动解压并创建桌面快捷方式)".to_owned(),
            String::new(),
        ),
        CustomDeployKind::SingleExePortable => {
            let original_exe = source
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("app.exe")
                .to_owned();
            (
                format!("{id}.exe"),
                PORTABLE_SENTINEL_COMMAND.to_owned(),
                InstallerFrameworkHint::Generic,
                "本地单文件工具 (独立目录归档并创建快捷方式)".to_owned(),
                original_exe,
            )
        }
        CustomDeployKind::FolderPortable => (
            format!("{id}.lrdir.zip"),
            PORTABLE_SENTINEL_COMMAND.to_owned(),
            InstallerFrameworkHint::Generic,
            "本地免安装目录 (自动归档带入新系统并创建快捷方式)".to_owned(),
            String::new(),
        ),
    }
}

fn infer_kind_from_extension(path: &Path) -> CustomDeployKind {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "7z" | "zip" | "rar") {
        CustomDeployKind::ArchivePortable
    } else {
        CustomDeployKind::Installer
    }
}

/// 读取文件前 512 KiB 与后 512 KiB 特征串，识别常见安装包框架及静默参数。
pub fn detect_installer_signature(path: &Path) -> (InstallerFrameworkHint, String, &'static str) {
    let is_msi = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("msi"));
    if is_msi {
        return (
            InstallerFrameworkHint::Msi,
            r#"msiexec.exe /i "{installer}" /qn /norestart"#.to_owned(),
            "MSI 安装包",
        );
    }

    let Ok(mut file) = File::open(path) else {
        return (
            InstallerFrameworkHint::Generic,
            r#""{installer}" /S"#.to_owned(),
            "常规安装器 /S",
        );
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    const WINDOW: usize = 512 * 1024;
    let mut probe = Vec::with_capacity((len.min((WINDOW * 2) as u64)) as usize);
    let mut head = vec![0_u8; (len as usize).min(WINDOW)];
    if file.read_exact(&mut head).is_ok() {
        probe.extend_from_slice(&head);
    }
    if len > WINDOW as u64 {
        let tail_start = len.saturating_sub(WINDOW as u64);
        if file.seek(SeekFrom::Start(tail_start)).is_ok() {
            let mut tail = vec![0_u8; WINDOW];
            if let Ok(n) = file.read(&mut tail) {
                probe.extend_from_slice(&tail[..n]);
            }
        }
    }

    if contains_ascii_bytes(&probe, b"Inno Setup")
        || contains_ascii_bytes(&probe, b"InnoSetupLdrWindow")
    {
        (
            InstallerFrameworkHint::InnoSetup,
            r#""{installer}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"#.to_owned(),
            "Inno Setup 自动静默",
        )
    } else if contains_ascii_bytes(&probe, b"Nullsoft.NSIS")
        || contains_ascii_bytes(&probe, b"Nullsoft Install System")
    {
        (
            InstallerFrameworkHint::Nsis,
            r#""{installer}" /S"#.to_owned(),
            "NSIS 自动静默",
        )
    } else if contains_ascii_bytes(&probe, b"WixBurn") || contains_ascii_bytes(&probe, b".wixburn")
    {
        (
            InstallerFrameworkHint::Generic,
            r#""{installer}" /quiet /norestart"#.to_owned(),
            "WiX Burn 自动静默",
        )
    } else if contains_ascii_bytes(&probe, b"InstallShield") {
        (
            InstallerFrameworkHint::Generic,
            r#""{installer}" /s /v"/qn REBOOT=ReallySuppress""#.to_owned(),
            "InstallShield 自动静默",
        )
    } else {
        (
            InstallerFrameworkHint::Generic,
            r#""{installer}" /S"#.to_owned(),
            "通用默认 /S",
        )
    }
}

fn contains_ascii_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn allocate_unique_id(preferred: &str, rel_path: &str, used_ids: &mut BTreeSet<String>) -> String {
    let base = if !preferred.trim().is_empty() {
        preferred
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
    } else {
        let digest = lr_core::hash::sha256_bytes(rel_path.to_ascii_lowercase().as_bytes());
        let hex: String = digest.chars().take(12).collect();
        format!("local-{hex}")
    };
    let mut candidate = if base.is_empty() {
        "local-app".to_owned()
    } else {
        base.chars().take(100).collect()
    };
    let mut seq = 1usize;
    while !used_ids.insert(candidate.to_ascii_lowercase()) {
        candidate = format!("{}-{seq}", candidate.chars().take(90).collect::<String>());
        seq += 1;
    }
    candidate
}

fn allocate_unique_filename(
    preferred: &str,
    id: &str,
    used_filenames: &mut BTreeSet<String>,
) -> String {
    let mut candidate = preferred.to_owned();
    let mut seq = 1usize;
    while !used_filenames.insert(candidate.to_ascii_lowercase()) {
        candidate = format!("{id}-{seq}.bin");
        seq += 1;
    }
    candidate
}

/// 将用户选择的 C盘/D盘/自定义路径策略同步写入已选软件清单（含远程和本地包）。
pub fn apply_location_policy(
    packages: &mut [SelectedSoftwarePackage],
    policy: &SoftwareInstallLocationConfig,
) {
    for package in packages {
        if let Some(spec) = &mut package.custom_spec {
            spec.location_policy = policy.clone();
            if spec.install_subdir.trim().is_empty() {
                spec.install_subdir = sanitize_subdir_name(&package.name, &package.id);
            }
        } else {
            package.custom_spec = Some(CustomPackageSpec {
                is_local: false,
                local_relative_path: String::new(),
                deploy_kind: CustomDeployKind::Installer,
                installer_framework: infer_remote_installer_framework(
                    &package.filename,
                    &package.silent_command,
                ),
                install_subdir: sanitize_subdir_name(&package.name, &package.id),
                override_install_dir: String::new(),
                shortcut_target_rel: String::new(),
                shortcut_name: package.name.clone(),
                create_desktop_shortcut: true,
                create_start_menu_shortcut: true,
                optional_reg_rel: String::new(),
                location_policy: policy.clone(),
            });
        }
    }
}

pub fn stage_local_package(
    custom_apps_root: &Path,
    package: &SelectedSoftwarePackage,
    destination_dir: &Path,
) -> Result<u64> {
    let spec = package
        .custom_spec
        .as_ref()
        .filter(|s| s.is_local)
        .ok_or_else(|| anyhow::anyhow!("package {} is not a local custom package", package.id))?;
    let source = resolve_safe_local_subpath(custom_apps_root, &spec.local_relative_path)?;
    let destination = destination_dir.join(&package.filename);
    if destination.exists() {
        let _ = std::fs::remove_file(&destination);
    }
    if spec.deploy_kind == CustomDeployKind::FolderPortable {
        pack_directory_to_store_zip(&source, &destination)
    } else {
        copy_plain_file_verified(&source, &destination)
    }
}

fn resolve_safe_local_subpath(root: &Path, relative: &str) -> Result<PathBuf> {
    let root_meta = std::fs::symlink_metadata(root)
        .with_context(|| format!("inspect custom_apps root {}", root.display()))?;
    if !root_meta.is_dir() || root_meta.file_type().is_symlink() || is_reparse_point(&root_meta) {
        bail!("custom_apps root is not an ordinary directory");
    }
    let rel_path = Path::new(relative);
    if relative.trim().is_empty() || relative.contains(':') {
        bail!("local_relative_path is invalid: {relative}");
    }
    let mut current = root.to_path_buf();
    let mut count = 0usize;
    for component in rel_path.components() {
        match component {
            Component::Normal(part) => {
                current.push(part);
                let meta = std::fs::symlink_metadata(&current)
                    .with_context(|| format!("inspect local path {}", current.display()))?;
                if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                    bail!(
                        "local software path contains symlink/reparse point: {}",
                        current.display()
                    );
                }
                count += 1;
            }
            _ => bail!("local_relative_path contains disallowed traversal: {relative}"),
        }
    }
    if count == 0 {
        bail!("local_relative_path has no components");
    }
    Ok(current)
}

fn directory_contains_executable(dir: &Path) -> bool {
    walkdir::WalkDir::new(dir)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .any(|entry| {
            entry.file_type().is_file()
                && entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        })
}

fn directory_payload_bytes(dir: &Path) -> u64 {
    walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok().map(|m| m.len()))
        .sum()
}

fn format_human_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let val = bytes as f64;
    if val >= GIB {
        format!("{:.2} GB", val / GIB)
    } else if val >= MIB {
        format!("{:.1} MB", val / MIB)
    } else if val >= KIB {
        format!("{:.0} KB", val / KIB)
    } else {
        format!("{bytes} B")
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::native_download_controller::NativeDownloadController;
    use lr_core::custom_software_deploy::InstallDrivePreference;
    use lr_core::scoped_temp_file::ScopedTempDir;
    use lr_core::software_install::validate_selected_packages;

    #[test]
    fn scans_all_four_local_types_and_stages_payloads() {
        let temp = ScopedTempDir::create_in(&std::env::temp_dir(), "lr-local-cat").unwrap();
        let root = temp.path().join("custom_apps");
        std::fs::create_dir_all(root.join("安装类")).unwrap();
        std::fs::create_dir_all(root.join("解压便携类")).unwrap();
        std::fs::create_dir_all(root.join("单文件工具")).unwrap();
        std::fs::create_dir_all(root.join("免安装目录").join("FastCopy")).unwrap();

        std::fs::write(
            root.join("安装类").join("MyInnoApp.exe"),
            b"MZ\x00\x00Inno Setup Setup Data",
        )
        .unwrap();
        std::fs::write(
            root.join("解压便携类").join("7zTool.7z"),
            b"7z\xbc\xaf\x27\x1cDATA",
        )
        .unwrap();
        std::fs::write(root.join("单文件工具").join("Geek.exe"), b"MZ-GEEK-TOOL").unwrap();
        std::fs::write(
            root.join("免安装目录")
                .join("FastCopy")
                .join("FastCopy.exe"),
            b"MZ-FASTCOPY",
        )
        .unwrap();

        let categories = scan_local_software_categories(&root);
        assert_eq!(categories.len(), 4);

        let mut selected: Vec<SelectedSoftwarePackage> = categories
            .iter()
            .flat_map(|c| c.items.iter())
            .filter_map(NativeDownloadController::selected_package)
            .collect();
        assert_eq!(selected.len(), 4);

        let policy = SoftwareInstallLocationConfig {
            preference: InstallDrivePreference::PreferDDrive,
            custom_directory: String::new(),
        };
        apply_location_policy(&mut selected, &policy);
        validate_selected_packages(&selected).unwrap();

        let inno = selected
            .iter()
            .find(|p| p.name == "MyInnoApp")
            .expect("inno item");
        assert!(inno.silent_command.contains("/VERYSILENT"));
        assert_eq!(
            inno.custom_spec.as_ref().unwrap().installer_framework,
            InstallerFrameworkHint::InnoSetup
        );

        let stage_dir = temp.path().join("staged");
        std::fs::create_dir_all(&stage_dir).unwrap();
        for pkg in &selected {
            let bytes = stage_local_package(&root, pkg, &stage_dir).unwrap();
            assert!(bytes > 0);
            assert!(stage_dir.join(&pkg.filename).is_file());
        }
    }

    #[test]
    fn catalog_json_overrides_auto_scanned_entry() {
        let temp = ScopedTempDir::create_in(&std::env::temp_dir(), "lr-local-ovr").unwrap();
        let root = temp.path().join("custom_apps");
        std::fs::create_dir_all(root.join("安装类")).unwrap();
        std::fs::write(root.join("安装类").join("Setup.exe"), b"MZ-DATA").unwrap();
        std::fs::write(
            root.join("catalog.json"),
            r#"{
              "items": [
                {
                  "id": "custom-setup",
                  "name": "定制安装包",
                  "category": "常用装机",
                  "local_relative_path": "安装类\\Setup.exe",
                  "deploy_kind": "installer",
                  "silent_command": "\"{installer}\" /CUSTOM_SILENT",
                  "override_install_dir": "D:\\MyTools\\CustomApp"
                }
              ]
            }"#,
        )
        .unwrap();

        let categories = scan_local_software_categories(&root);
        assert_eq!(categories.len(), 1);
        assert_eq!(categories[0].name, "常用装机");
        assert_eq!(categories[0].items.len(), 1);
        assert_eq!(categories[0].items[0].id, "custom-setup");
        assert_eq!(
            categories[0].items[0].silent_command.as_deref(),
            Some(r#""{installer}" /CUSTOM_SILENT"#)
        );
    }
}
