//! 本文件核心作用：扫描 custom_apps 本地四态软件仓库、嗅探安装器静默参数、生成目录分类并暂存本地软件包载荷。

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use lr_core::custom_software_deploy::{
    copy_plain_file_verified, infer_remote_installer_framework, pack_directory_to_store_zip,
    sanitize_subdir_name, CustomDeployKind, CustomPackageSpec, CustomSourceKind,
    InstallerFrameworkHint, SoftwareInstallLocationConfig,
};
use lr_core::download_integrity::validate_download_url;
use lr_core::lanzou_parser::{is_lanzou_url, sanitize_resolved_filename};
use lr_core::software_install::{SelectedSoftwarePackage, PORTABLE_SENTINEL_COMMAND};

use crate::download::config::{OnlineSoftware, SoftwareCategory};

pub const CUSTOM_APPS_DIR_NAME: &str = "custom_apps";
pub const USER_SOURCES_FILE_NAME: &str = "user_sources.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSoftwareEntry {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub category: String,
    pub url: String,
    #[serde(default)]
    pub extraction_code: String,
    #[serde(default = "default_smart_auto")]
    pub deploy_kind: CustomDeployKind,
    #[serde(default)]
    pub custom_silent_args: String,
    #[serde(default)]
    pub shortcut_target_rel: String,
    #[serde(default = "default_true")]
    pub create_desktop_shortcut: bool,
    #[serde(default = "default_true")]
    pub create_start_menu_shortcut: bool,
    #[serde(default)]
    pub file_size_hint: String,
}

fn default_smart_auto() -> CustomDeployKind {
    CustomDeployKind::SmartAuto
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSoftwareSourcesConfig {
    #[serde(default = "default_true")]
    pub include_official_source: bool,
    #[serde(default)]
    pub items: Vec<UserSoftwareEntry>,
}

impl Default for UserSoftwareSourcesConfig {
    fn default() -> Self {
        Self {
            include_official_source: true,
            items: Vec::new(),
        }
    }
}

pub fn ensure_executable_custom_apps_dirs() -> Result<PathBuf> {
    let root = executable_custom_apps_root()
        .ok_or_else(|| anyhow::anyhow!("无法定位 custom_apps 目录路径"))?;
    for folder in [
        &root,
        &root.join("安装类"),
        &root.join("解压便携类"),
        &root.join("单文件工具"),
        &root.join("免安装目录"),
    ] {
        std::fs::create_dir_all(folder)
            .with_context(|| format!("创建目录 {} 失败", folder.display()))?;
    }
    Ok(root)
}

pub fn load_executable_user_sources() -> UserSoftwareSourcesConfig {
    let Some(root) = executable_custom_apps_root() else {
        return UserSoftwareSourcesConfig::default();
    };
    load_user_sources_from_root(&root)
}

pub fn load_user_sources_from_root(root: &Path) -> UserSoftwareSourcesConfig {
    let path = root.join(USER_SOURCES_FILE_NAME);
    if !path.is_file() {
        return UserSoftwareSourcesConfig::default();
    }
    match std::fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))
        .and_then(|raw| {
            serde_json::from_str::<UserSoftwareSourcesConfig>(&raw)
                .with_context(|| format!("parse {}", path.display()))
        }) {
        Ok(cfg) => cfg,
        Err(error) => {
            log::warn!("[USER_SOURCES] 解析失败，使用空配置: {error:#}");
            UserSoftwareSourcesConfig::default()
        }
    }
}

pub fn save_executable_user_sources(config: &UserSoftwareSourcesConfig) -> Result<()> {
    let root = ensure_executable_custom_apps_dirs()?;
    save_user_sources_to_root(&root, config)
}

pub fn save_user_sources_to_root(root: &Path, config: &UserSoftwareSourcesConfig) -> Result<()> {
    std::fs::create_dir_all(root)?;
    let target = root.join(USER_SOURCES_FILE_NAME);
    let tmp = root.join(format!(
        "{USER_SOURCES_FILE_NAME}.tmp.{}",
        std::process::id()
    ));
    let json = serde_json::to_string_pretty(config).context("序列化 user_sources.json 失败")?;
    std::fs::write(&tmp, json.as_bytes())
        .with_context(|| format!("写入 {} 失败", tmp.display()))?;
    if target.exists() {
        let _ = std::fs::remove_file(&target);
    }
    std::fs::rename(&tmp, &target)
        .with_context(|| format!("原子替换 {} 失败", target.display()))?;
    Ok(())
}

pub fn scan_all_custom_software_categories() -> (Vec<SoftwareCategory>, bool) {
    let user_sources = load_executable_user_sources();
    let mut categories = build_user_configured_categories(&user_sources);
    categories.extend(scan_executable_custom_apps());
    (categories, user_sources.include_official_source)
}

pub fn build_user_configured_categories(
    config: &UserSoftwareSourcesConfig,
) -> Vec<SoftwareCategory> {
    let mut used_ids = BTreeSet::new();
    let mut used_filenames = BTreeSet::new();
    let mut grouped: Vec<(String, Vec<OnlineSoftware>)> = Vec::new();

    for entry in &config.items {
        let name = entry.name.trim();
        let url_trimmed = entry.url.trim();
        if name.is_empty() || url_trimmed.is_empty() {
            continue;
        }
        if validate_download_url(url_trimmed, true).is_err() {
            log::warn!(
                "[USER_SOURCES] 跳过无效链接条目 name={} url={}",
                name,
                url_trimmed
            );
            continue;
        }
        let is_lanzou = is_lanzou_url(url_trimmed);
        let source_kind = if is_lanzou {
            CustomSourceKind::Lanzou
        } else {
            CustomSourceKind::DirectUrl
        };
        let id = allocate_unique_id(&entry.id, name, &mut used_ids);
        let raw_filename = if is_lanzou {
            format!("{id}.lanzou.pkg")
        } else {
            let candidate = url_trimmed
                .split(['?', '#'])
                .next()
                .and_then(|base| base.rsplit('/').next())
                .filter(|seg| !seg.is_empty() && seg.contains('.'))
                .unwrap_or("");
            if candidate.is_empty() {
                format!("{id}.pkg")
            } else {
                sanitize_resolved_filename(candidate, &id)
            }
        };
        let staged_filename = allocate_unique_filename(&raw_filename, &id, &mut used_filenames);
        let custom_args = entry.custom_silent_args.trim().to_owned();
        let (silent_command, framework, deploy_kind) = match entry.deploy_kind {
            CustomDeployKind::Installer => {
                let cmd = if !custom_args.is_empty() {
                    if custom_args.contains("{installer}") {
                        custom_args.clone()
                    } else {
                        format!("\"{{installer}}\" {custom_args}")
                    }
                } else if staged_filename.to_ascii_lowercase().ends_with(".msi") {
                    r#"msiexec.exe /i "{installer}" /qn /norestart"#.to_owned()
                } else {
                    r#""{installer}" /S"#.to_owned()
                };
                let fw = infer_remote_installer_framework(&staged_filename, &cmd);
                (cmd, fw, CustomDeployKind::Installer)
            }
            other => (
                PORTABLE_SENTINEL_COMMAND.to_owned(),
                InstallerFrameworkHint::Generic,
                other,
            ),
        };

        let code = entry.extraction_code.trim().to_owned();
        let source_badge = if is_lanzou {
            if code.is_empty() {
                "蓝奏云"
            } else {
                "蓝奏云(密码)"
            }
        } else {
            "网盘/官网"
        };
        let size_badge = if code.is_empty() {
            source_badge.to_owned()
        } else {
            format!("{source_badge} · 提取码 {code}")
        };
        let subdir = sanitize_subdir_name(name, &id);
        let description = if code.is_empty() {
            format!("{source_badge} · 免密直达")
        } else {
            format!("{source_badge} · 提取码 {code}")
        };

        let software = OnlineSoftware {
            id: id.clone(),
            name: name.to_owned(),
            description,
            update_date: String::new(),
            file_size: size_badge,
            version: Some(if code.is_empty() {
                "免密".to_owned()
            } else {
                code.clone()
            }),
            icon_url: None,
            download_url: url_trimmed.to_owned(),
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
                is_local: false,
                source_kind,
                extraction_code: code,
                custom_silent_args: custom_args,
                local_relative_path: String::new(),
                deploy_kind,
                installer_framework: framework,
                install_subdir: subdir,
                override_install_dir: String::new(),
                shortcut_target_rel: entry.shortcut_target_rel.trim().to_owned(),
                shortcut_name: name.to_owned(),
                create_desktop_shortcut: entry.create_desktop_shortcut,
                create_start_menu_shortcut: entry.create_start_menu_shortcut,
                optional_reg_rel: String::new(),
                location_policy: SoftwareInstallLocationConfig::default(),
            }),
        };

        let cat_name = if entry.category.trim().is_empty() {
            "我的装机软件".to_owned()
        } else {
            entry.category.trim().to_owned()
        };
        if let Some((_, list)) = grouped.iter_mut().find(|(n, _)| n == &cat_name) {
            list.push(software);
        } else {
            grouped.push((cat_name, vec![software]));
        }
    }

    grouped
        .into_iter()
        .enumerate()
        .map(|(idx, (name, items))| SoftwareCategory {
            id: format!("user-source-{idx}"),
            name,
            description: "由“管理我的软件”可视化配置的蓝奏云或直链软件".to_owned(),
            items,
        })
        .collect()
}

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
            source_kind: CustomSourceKind::Local,
            extraction_code: String::new(),
            custom_silent_args: String::new(),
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
        CustomDeployKind::SmartAuto => {
            if meta.is_file() {
                if meta.len() == 0 {
                    return None;
                }
            } else if !meta.is_dir() || !directory_contains_executable(path) {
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
            source_kind: CustomSourceKind::Local,
            extraction_code: String::new(),
            custom_silent_args: String::new(),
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
        CustomDeployKind::FolderPortable | CustomDeployKind::SmartAuto => (
            format!("{id}.lrdir.zip"),
            PORTABLE_SENTINEL_COMMAND.to_owned(),
            InstallerFrameworkHint::Generic,
            "本地智能/目录软件 (自动部署并创建快捷方式)".to_owned(),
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
                source_kind: CustomSourceKind::DirectUrl,
                extraction_code: String::new(),
                custom_silent_args: String::new(),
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

/// 管理员加密总目录文件名（存放在 `<exe_dir>\bin\custom_catalog.dat`）。
pub const MASTER_CATALOG_FILE_NAME: &str = "custom_catalog.dat";

fn slugify_ascii_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn default_master_schema_version() -> u32 {
    4
}

fn default_admin_salt_value() -> String {
    lr_core::admin_vault::compile_time_admin_salt().to_string()
}

fn default_admin_hash_value() -> String {
    lr_core::admin_vault::compile_time_admin_password_sha256().to_string()
}

/// 自定义系统镜像条目（支持直链与蓝奏云分享链接，保存后在“自定义镜像”标签展示）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomSystemImageEntry {
    #[serde(default)]
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub os_tag: String,
    pub download_url: String,
    #[serde(default)]
    pub extraction_code: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl CustomSystemImageEntry {
    pub fn normalized(&self, fallback_index: usize) -> Self {
        let mut copy = self.clone();
        copy.display_name = copy.display_name.trim().to_string();
        copy.os_tag = copy.os_tag.trim().to_string();
        if copy.os_tag.is_empty() {
            copy.os_tag = if copy.is_win11() {
                "Win11".to_string()
            } else {
                "Win10".to_string()
            };
        }
        copy.download_url = copy.download_url.trim().to_string();
        copy.extraction_code = copy.extraction_code.trim().to_string();
        copy.filename = copy.filename.trim().to_string();
        copy.sha256 = copy.sha256.trim().to_ascii_lowercase();
        copy.description = copy.description.trim().to_string();
        copy.id = copy.id.trim().to_string();
        if copy.id.is_empty() {
            let slug = slugify_ascii_id(&copy.display_name);
            copy.id = if slug.is_empty() {
                format!("custom-sys-{:03}", fallback_index + 1)
            } else {
                format!("custom-sys-{slug}-{:03}", fallback_index + 1)
            };
        }
        copy
    }

    pub fn is_win11(&self) -> bool {
        let lower_tag = self.os_tag.to_ascii_lowercase();
        let lower_name = self.display_name.to_ascii_lowercase();
        lower_tag.contains("11")
            || lower_name.contains("win11")
            || lower_name.contains("windows 11")
    }

    pub fn to_online_system(&self) -> crate::download::config::OnlineSystem {
        crate::download::config::OnlineSystem {
            download_url: self.download_url.clone(),
            display_name: self.display_name.clone(),
            is_win11: self.is_win11(),
            filename: (!self.filename.is_empty()).then(|| self.filename.clone()),
            md5: None,
            sha256: (!self.sha256.is_empty()).then(|| self.sha256.clone()),
        }
    }
}

/// 管理员可编排的软件分类节点（支持空分类占位、增删改查与调序）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedSoftwareCategory {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub items: Vec<UserSoftwareEntry>,
}

/// 管理员统一托管的加密总目录（存储在 `bin\custom_catalog.dat`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomMasterCatalog {
    #[serde(default = "default_master_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_admin_salt_value")]
    pub admin_salt: String,
    #[serde(default = "default_admin_hash_value")]
    pub admin_password_sha256: String,
    #[serde(default)]
    pub location: SoftwareInstallLocationConfig,
    #[serde(default)]
    pub software_categories: Vec<ManagedSoftwareCategory>,
    #[serde(default)]
    pub custom_systems: Vec<CustomSystemImageEntry>,
    #[serde(default)]
    pub custom_lanzou_domains: Vec<String>,
}

impl Default for CustomMasterCatalog {
    fn default() -> Self {
        Self {
            schema_version: default_master_schema_version(),
            admin_salt: default_admin_salt_value(),
            admin_password_sha256: default_admin_hash_value(),
            location: SoftwareInstallLocationConfig::default(),
            software_categories: default_managed_software_categories(),
            custom_systems: Vec::new(),
            custom_lanzou_domains: Vec::new(),
        }
    }
}

/// 生成默认 13 个纯净空白软件分类（零内置第三方作者软件）。
pub fn default_managed_software_categories() -> Vec<ManagedSoftwareCategory> {
    const DEFAULTS: &[(&str, &str)] = &[
        ("cat_security", "安全防护"),
        ("cat_browser", "网页浏览器"),
        ("cat_chat", "聊天与会议"),
        ("cat_office", "办公与笔记"),
        ("cat_pdf", "文档与 PDF"),
        ("cat_cloud", "云盘与同步"),
        ("cat_archive", "压缩与解压"),
        ("cat_dev", "开发工具"),
        ("cat_runtime", "运行库与环境"),
        ("cat_network", "网络工具"),
        ("cat_remote", "远程控制"),
        ("cat_download", "下载工具"),
        ("cat_media", "影音播放与制作"),
    ];
    DEFAULTS
        .iter()
        .map(|(id, name)| ManagedSoftwareCategory {
            id: (*id).to_string(),
            name: (*name).to_string(),
            description: String::new(),
            items: Vec::new(),
        })
        .collect()
}

impl CustomMasterCatalog {
    pub fn normalize(&mut self) {
        if self.schema_version < 4 {
            self.schema_version = 4;
        }
        if self.admin_salt.trim().is_empty() || self.admin_password_sha256.trim().len() != 64 {
            self.admin_salt = default_admin_salt_value();
            self.admin_password_sha256 = default_admin_hash_value();
        }
        self.location.custom_directory = self.location.custom_directory.trim().to_string();

        let mut normalized_domains = Vec::new();
        for domain in &self.custom_lanzou_domains {
            if let Some(norm) = lr_core::lanzou_parser::normalize_mirror_domain_entry(domain) {
                if !normalized_domains.iter().any(|existing| existing == &norm) {
                    normalized_domains.push(norm);
                }
            }
        }
        self.custom_lanzou_domains = normalized_domains;

        for (cat_idx, cat) in self.software_categories.iter_mut().enumerate() {
            cat.name = cat.name.trim().to_string();
            if cat.name.is_empty() {
                cat.name = format!("未命名分类 {}", cat_idx + 1);
            }
            cat.description = cat.description.trim().to_string();
            cat.id = cat.id.trim().to_string();
            if cat.id.is_empty() {
                let slug = slugify_ascii_id(&cat.name);
                cat.id = if slug.is_empty() {
                    format!("cat-{}", cat_idx + 1)
                } else {
                    format!("cat-{slug}")
                };
            }
            for item in &mut cat.items {
                item.category = cat.name.clone();
                if item.id.trim().is_empty() {
                    let slug = slugify_ascii_id(&item.name);
                    if !slug.is_empty() {
                        item.id = format!("{}-{slug}", cat.id);
                    }
                }
            }
        }

        for (idx, system) in self.custom_systems.iter_mut().enumerate() {
            *system = system.normalized(idx);
        }
    }

    pub fn enabled_custom_systems(&self) -> Vec<CustomSystemImageEntry> {
        self.custom_systems
            .iter()
            .filter(|item| {
                item.enabled
                    && !item.display_name.trim().is_empty()
                    && !item.download_url.trim().is_empty()
            })
            .cloned()
            .collect()
    }
}

/// 返回正式运行的加密总目录路径：`bin\custom_catalog.dat`。
pub fn executable_master_catalog_path() -> PathBuf {
    crate::utils::path::get_bin_dir().join(MASTER_CATALOG_FILE_NAME)
}

fn random_vault_bytes<const N: usize>() -> Result<[u8; N]> {
    #[cfg(windows)]
    {
        use windows::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let mut bytes = [0u8; N];
        let status = unsafe {
            BCryptGenRandom(
                BCRYPT_ALG_HANDLE::default(),
                &mut bytes,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status.is_err() {
            anyhow::bail!("BCryptGenRandom 失败: 0x{:08X}", status.0 as u32);
        }
        Ok(bytes)
    }
    #[cfg(not(windows))]
    {
        Ok([0xA5u8; N])
    }
}

const BUILTIN_MASTER_CATALOG_BLOB: &[u8] =
    include_bytes!("../../../assets/release/bin/custom_catalog.dat");

fn load_builtin_master_catalog() -> Option<CustomMasterCatalog> {
    let plain = lr_core::admin_vault::decrypt_catalog_payload(BUILTIN_MASTER_CATALOG_BLOB).ok()?;
    let mut catalog = serde_json::from_slice::<CustomMasterCatalog>(&plain).ok()?;
    catalog.normalize();
    Some(catalog)
}

/// 加载 `<exe_dir>\bin\custom_catalog.dat`；如存在旧版明文 `user_sources.json`，自动迁移并销毁旧明文；
/// 若均不存在，则解包内置的预配置加密目录并自动释放到 `bin\custom_catalog.dat`。
pub fn load_executable_master_catalog() -> CustomMasterCatalog {
    let vault_path = executable_master_catalog_path();
    let legacy_root = executable_custom_apps_root();
    let has_legacy = legacy_root
        .as_deref()
        .is_some_and(|root| root.join(USER_SOURCES_FILE_NAME).is_file());
    if vault_path.is_file() || has_legacy {
        return load_master_catalog_at(&vault_path, legacy_root.as_deref());
    }
    if let Some(builtin) = load_builtin_master_catalog() {
        if let Some(parent) = vault_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&vault_path, BUILTIN_MASTER_CATALOG_BLOB);
        return builtin;
    }
    load_master_catalog_at(&vault_path, legacy_root.as_deref())
}

/// 将加密总目录保存至 `<exe_dir>\bin\custom_catalog.dat`。
pub fn save_executable_master_catalog(catalog: &CustomMasterCatalog) -> Result<()> {
    let vault_path = executable_master_catalog_path();
    save_master_catalog_at(&vault_path, catalog)
}

pub fn load_master_catalog_at(
    vault_path: &Path,
    legacy_apps_root: Option<&Path>,
) -> CustomMasterCatalog {
    if vault_path.is_file() {
        match std::fs::read(vault_path)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| lr_core::admin_vault::decrypt_catalog_payload(&bytes))
            .and_then(|plain| Ok(serde_json::from_slice::<CustomMasterCatalog>(&plain)?))
        {
            Ok(mut catalog) => {
                catalog.normalize();
                return catalog;
            }
            Err(error) => {
                log::warn!(
                    "[CATALOG VAULT] 无法加载加密目录 {}，回退默认分类: {error:#}",
                    vault_path.display()
                );
            }
        }
    }

    if let Some(apps_root) = legacy_apps_root {
        let legacy_file = apps_root.join(USER_SOURCES_FILE_NAME);
        if legacy_file.is_file() {
            let legacy = load_user_sources_from_root(apps_root);
            let mut migrated = CustomMasterCatalog::default();
            for mut entry in legacy.items {
                let target_cat = entry.category.trim().to_string();
                let cat_name = if target_cat.is_empty() {
                    "常用软件".to_string()
                } else {
                    target_cat
                };
                entry.category = cat_name.clone();
                if let Some(existing) = migrated
                    .software_categories
                    .iter_mut()
                    .find(|cat| cat.name == cat_name)
                {
                    existing.items.push(entry);
                } else {
                    migrated.software_categories.push(ManagedSoftwareCategory {
                        id: format!("cat-{}", migrated.software_categories.len() + 1),
                        name: cat_name,
                        description: String::new(),
                        items: vec![entry],
                    });
                }
            }
            migrated.normalize();
            if let Err(error) = save_master_catalog_at(vault_path, &migrated) {
                log::warn!("[CATALOG VAULT] 迁移旧软件源配置失败: {error:#}");
            } else if let Err(error) = std::fs::remove_file(&legacy_file) {
                log::warn!("[CATALOG VAULT] 删除旧明文配置文件失败: {error:#}");
            } else {
                log::info!(
                    "[CATALOG VAULT] 已将旧配置迁移至加密总目录 {}",
                    vault_path.display()
                );
            }
            return migrated;
        }
    }

    CustomMasterCatalog::default()
}

pub fn save_master_catalog_at(vault_path: &Path, catalog: &CustomMasterCatalog) -> Result<()> {
    let mut normalized = catalog.clone();
    normalized.normalize();
    if let Some(parent) = vault_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec(&normalized)?;
    let nonce = random_vault_bytes::<{ lr_core::admin_vault::VAULT_NONCE_LEN }>()?;
    let blob = lr_core::admin_vault::encrypt_catalog_payload(&json, nonce);
    let tmp_path = vault_path.with_extension("dat.tmp");
    std::fs::write(&tmp_path, &blob)?;
    if vault_path.exists() {
        let _ = std::fs::remove_file(vault_path);
    }
    std::fs::rename(&tmp_path, vault_path)?;
    Ok(())
}

/// 校验管理员密码（加盐 SHA-256 常量时间比对）。
pub fn verify_master_catalog_password(catalog: &CustomMasterCatalog, candidate: &str) -> bool {
    lr_core::admin_vault::verify_salted_password(
        &catalog.admin_salt,
        &catalog.admin_password_sha256,
        candidate,
    )
}

/// 修改管理员密码并生成新盐值，调用后需由外层持久化保存 `CustomMasterCatalog`。
pub fn update_master_catalog_password(
    catalog: &mut CustomMasterCatalog,
    current_password: &str,
    new_password: &str,
) -> Result<()> {
    if !verify_master_catalog_password(catalog, current_password) {
        anyhow::bail!("当前管理员密码不正确");
    }
    if new_password.chars().count() < 4 {
        anyhow::bail!("新管理员密码长度不能少于 4 位");
    }
    let salt_bytes = random_vault_bytes::<16>()?;
    let new_salt: String = salt_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let new_hash = lr_core::admin_vault::compute_salted_password_sha256(&new_salt, new_password);
    catalog.admin_salt = new_salt;
    catalog.admin_password_sha256 = new_hash;
    Ok(())
}

/// 基于加密总目录及可选本地 `custom_apps` 目录构建软件分类（绝不包含任何作者内置软件）。
pub fn build_master_software_categories(
    catalog: &CustomMasterCatalog,
    include_empty: bool,
    local_apps_root: Option<&Path>,
) -> Vec<SoftwareCategory> {
    let mut result = Vec::new();
    for category in &catalog.software_categories {
        let cat_name = category.name.trim();
        if cat_name.is_empty() {
            continue;
        }
        let mut enabled_entries = Vec::new();
        for item in &category.items {
            let mut copy = item.clone();
            copy.category = cat_name.to_string();
            enabled_entries.push(copy);
        }
        let mut built: Vec<OnlineSoftware> = if enabled_entries.is_empty() {
            Vec::new()
        } else {
            let tmp = UserSoftwareSourcesConfig {
                include_official_source: false,
                items: enabled_entries,
            };
            build_user_configured_categories(&tmp)
                .into_iter()
                .flat_map(|c| c.items)
                .collect()
        };
        for item in &mut built {
            if let Some(spec) = &mut item.custom_spec {
                spec.location_policy = catalog.location.clone();
            }
        }
        if !built.is_empty() || include_empty {
            result.push(SoftwareCategory {
                id: if category.id.trim().is_empty() {
                    cat_name.to_string()
                } else {
                    category.id.clone()
                },
                name: cat_name.to_string(),
                description: category.description.clone(),
                items: built,
            });
        }
    }

    if let Some(apps_root) = local_apps_root {
        for local_cat in scan_local_software_categories(apps_root) {
            if local_cat.items.is_empty() {
                continue;
            }
            if let Some(existing) = result
                .iter_mut()
                .find(|cat| cat.name.eq_ignore_ascii_case(&local_cat.name))
            {
                for item in local_cat.items {
                    if !existing
                        .items
                        .iter()
                        .any(|old| old.id == item.id || old.name == item.name)
                    {
                        existing.items.push(item);
                    }
                }
            } else {
                result.push(local_cat);
            }
        }
    }

    result
}

/// 加载正式运行的加密总目录，并返回完整软件分类列表（含空分类占位）与是否含本地/自定义源标记。
pub fn scan_master_and_local_software_categories(
    include_empty: bool,
) -> (CustomMasterCatalog, Vec<SoftwareCategory>, bool) {
    let catalog = load_executable_master_catalog();
    let local_root = executable_custom_apps_root();
    let categories =
        build_master_software_categories(&catalog, include_empty, local_root.as_deref());
    (catalog, categories, true)
}

/// 仅扫描本地离线 `custom_apps` 目录用于“系统安装 -> 预装应用”（网页链接+提取码类软件仅在前台手动打开）。
pub fn scan_local_only_preinstall_categories() -> Vec<SoftwareCategory> {
    executable_custom_apps_root()
        .map(|root| scan_local_software_categories(&root))
        .unwrap_or_default()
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

    #[test]
    fn saves_loads_and_builds_lanzou_and_direct_user_sources() {
        let temp = ScopedTempDir::create_in(&std::env::temp_dir(), "lr-user-src").unwrap();
        let root = temp.path().join("custom_apps");
        let config = UserSoftwareSourcesConfig {
            include_official_source: false,
            items: vec![
                UserSoftwareEntry {
                    id: String::new(),
                    name: "微信".to_owned(),
                    category: "日常办公".to_owned(),
                    url: "https://wwp.lanzouv.com/iWeChat".to_owned(),
                    extraction_code: "6688".to_owned(),
                    deploy_kind: CustomDeployKind::SmartAuto,
                    custom_silent_args: String::new(),
                    shortcut_target_rel: String::new(),
                    create_desktop_shortcut: true,
                    create_start_menu_shortcut: true,
                    file_size_hint: "180 MB".to_owned(),
                },
                UserSoftwareEntry {
                    id: String::new(),
                    name: "Everything".to_owned(),
                    category: "装机必备".to_owned(),
                    url: "https://www.voidtools.com/Everything-1.4.1.1026.x64-Setup.exe".to_owned(),
                    extraction_code: String::new(),
                    deploy_kind: CustomDeployKind::Installer,
                    custom_silent_args: "/S".to_owned(),
                    shortcut_target_rel: String::new(),
                    create_desktop_shortcut: true,
                    create_start_menu_shortcut: true,
                    file_size_hint: String::new(),
                },
            ],
        };

        save_user_sources_to_root(&root, &config).unwrap();
        let reloaded = load_user_sources_from_root(&root);
        assert_eq!(reloaded, config);
        assert!(!reloaded.include_official_source);

        let categories = build_user_configured_categories(&reloaded);
        assert_eq!(categories.len(), 2);
        let wechat = &categories[0].items[0];
        assert_eq!(wechat.name, "微信");
        let spec = wechat.custom_spec.as_ref().unwrap();
        assert_eq!(spec.source_kind, CustomSourceKind::Lanzou);
        assert_eq!(spec.extraction_code, "6688");
        assert_eq!(spec.deploy_kind, CustomDeployKind::SmartAuto);

        let selected: Vec<SelectedSoftwarePackage> = categories
            .iter()
            .flat_map(|c| c.items.iter())
            .filter_map(NativeDownloadController::selected_package)
            .collect();
        validate_selected_packages(&selected).unwrap();
    }

    #[test]
    fn master_catalog_defaults_to_13_empty_categories_and_zero_author_software() {
        let catalog = CustomMasterCatalog::default();
        assert_eq!(catalog.software_categories.len(), 13);
        assert!(catalog.custom_systems.is_empty());
        assert!(catalog
            .software_categories
            .iter()
            .all(|cat| cat.items.is_empty()));

        let for_download = build_master_software_categories(&catalog, true, None);
        assert_eq!(for_download.len(), 13);
        assert!(for_download.iter().all(|cat| cat.items.is_empty()));

        let for_preinstall = build_master_software_categories(&catalog, false, None);
        assert!(for_preinstall.is_empty());
    }

    #[test]
    fn master_catalog_vault_roundtrip_password_change_and_custom_system_work() {
        let temp = ScopedTempDir::create_in(&std::env::temp_dir(), "lr-master-vault").unwrap();
        let vault_path = temp.path().join("bin").join(MASTER_CATALOG_FILE_NAME);

        let mut catalog = CustomMasterCatalog::default();
        let test_salt = "unit_salt_1234";
        let old_secret = "unit_secret_alpha";
        let new_secret = "unit_secret_beta";
        catalog.admin_salt = test_salt.to_string();
        catalog.admin_password_sha256 =
            lr_core::admin_vault::compute_salted_password_sha256(test_salt, old_secret);
        catalog.location = SoftwareInstallLocationConfig {
            preference: InstallDrivePreference::ForceCDrive,
            custom_directory: String::new(),
        };
        catalog.custom_systems.push(CustomSystemImageEntry {
            id: String::new(),
            display_name: "Win11 24H2 自定义纯净版".to_string(),
            os_tag: "Win11".to_string(),
            download_url: "https://example.lanzouo.com/iSys12345".to_string(),
            extraction_code: "ab12".to_string(),
            filename: "Win11_24H2_Custom.iso".to_string(),
            sha256: String::new(),
            description: "个人定制镜像".to_string(),
            enabled: true,
        });
        catalog.software_categories[0]
            .items
            .push(UserSoftwareEntry {
                id: String::new(),
                name: "测试安全工具".to_string(),
                category: String::new(),
                url: "https://example.lanzouo.com/iApp123".to_string(),
                extraction_code: "9988".to_string(),
                deploy_kind: CustomDeployKind::SmartAuto,
                custom_silent_args: String::new(),
                shortcut_target_rel: String::new(),
                create_desktop_shortcut: true,
                create_start_menu_shortcut: false,
                file_size_hint: "10 MB".to_string(),
            });

        catalog.custom_lanzou_domains = vec![
            "https://lanzouy.com/abc".to_string(),
            "lanzouy.com".to_string(),
            "pan.lanzou99.cn".to_string(),
        ];
        save_master_catalog_at(&vault_path, &catalog).unwrap();
        let raw_bytes = std::fs::read(&vault_path).unwrap();
        assert!(raw_bytes.starts_with(lr_core::admin_vault::VAULT_MAGIC));
        assert!(!String::from_utf8_lossy(&raw_bytes).contains("Win11 24H2"));

        let mut loaded = load_master_catalog_at(&vault_path, None);
        assert!(verify_master_catalog_password(&loaded, old_secret));
        assert!(!verify_master_catalog_password(&loaded, new_secret));
        assert_eq!(loaded.custom_systems.len(), 1);
        assert!(loaded.custom_systems[0].is_win11());
        assert_eq!(
            loaded.custom_lanzou_domains,
            vec!["lanzouy.com".to_string(), "pan.lanzou99.cn".to_string()]
        );

        update_master_catalog_password(&mut loaded, old_secret, new_secret).unwrap();
        save_master_catalog_at(&vault_path, &loaded).unwrap();
        let reloaded = load_master_catalog_at(&vault_path, None);
        assert!(!verify_master_catalog_password(&reloaded, old_secret));
        assert!(verify_master_catalog_password(&reloaded, new_secret));

        let built = build_master_software_categories(&reloaded, true, None);
        assert_eq!(built.len(), 13);
        assert_eq!(built[0].items.len(), 1);
        let spec = built[0].items[0].custom_spec.as_ref().unwrap();
        assert_eq!(
            spec.location_policy.preference,
            InstallDrivePreference::ForceCDrive
        );
    }

    #[test]
    fn builtin_master_catalog_blob_decrypts_expected_entries() {
        let catalog = load_builtin_master_catalog().expect("builtin encrypted catalog valid");
        assert!(catalog.custom_systems.len() >= 2);
        let total_software: usize = catalog
            .software_categories
            .iter()
            .map(|c| c.items.len())
            .sum();
        assert!(total_software >= 20);
    }
}
