//! 本文件核心作用：原生在线下载页面无副作用控制器，负责目录选择与安装包计划生成。
//!
//! The Win32 page owns controls and notifications. This module owns catalogue
//! selection and turns an explicit user action into a validated task plan. It
//! never creates directories, starts aria2, opens files, or performs network
//! requests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use lr_core::download_integrity::{
    select_expected_hash, validate_download_filename, validate_download_url, DownloadFilenameError,
    DownloadUrlError, IntegrityConfigError, IntegrityRequirement,
};
use lr_core::software_install::SelectedSoftwarePackage;

use crate::core::local_software_catalog::CustomSystemImageEntry;
use crate::download::config::{ConfigManager, OnlineSoftware, OnlineSystem, SoftwareCategory};
use crate::download::lanzou::{SoftwareLinkHealth, SoftwareLinkProbeOutcome};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResourceCategory {
    CustomSystemImage,
    #[default]
    SystemImage,
    Software,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CatalogueState {
    #[default]
    NotLoaded,
    Loading,
    Ready,
    Failed(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SoftwareArchitecture {
    #[default]
    X64,
    X86,
    Nt5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadAction {
    Download,
    InstallAfterDownload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DownloadCompletion {
    None,
    OpenSystemImage(PathBuf),
    RunDownloadedInstaller {
        path: PathBuf,
        silent_command: Option<String>,
        requires_admin: bool,
    },
    DeployCustomSoftware {
        path: PathBuf,
        package: Box<SelectedSoftwarePackage>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadPlan {
    pub url: String,
    pub save_directory: PathBuf,
    pub filename: String,
    pub integrity: IntegrityRequirement,
    pub completion: DownloadCompletion,
    /// Per-file parallel connections passed explicitly to aria2.
    pub download_threads: u8,
    pub extraction_code: Option<String>,
    pub custom_headers: Vec<String>,
    pub is_local_custom: bool,
}

pub fn plan_remote_system_image(
    url: &str,
    save_directory: impl AsRef<Path>,
    integrity: IntegrityRequirement,
    allow_insecure_http: bool,
    download_threads: u8,
) -> Result<DownloadPlan, DownloadPlanError> {
    let save_directory = save_directory.as_ref();
    if save_directory.as_os_str().is_empty() {
        return Err(DownloadPlanError::EmptySaveDirectory);
    }
    let validated =
        validate_download_url(url, allow_insecure_http).map_err(DownloadPlanError::InvalidUrl)?;
    let filename = filename_from_url(validated.as_str(), "system.esd")?;
    let downloaded_path = save_directory.join(&filename);
    Ok(DownloadPlan {
        url: validated.into_string(),
        save_directory: save_directory.to_path_buf(),
        filename,
        integrity,
        completion: DownloadCompletion::OpenSystemImage(downloaded_path),
        download_threads: crate::core::app_config::normalize_download_threads(download_threads),
        extraction_code: None,
        custom_headers: Vec::new(),
        is_local_custom: false,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRow {
    pub name: String,
    pub resource_type: String,
    pub size: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerIntent {
    SelectCategory(ResourceCategory),
    SelectSoftwareCategory(usize),
    SelectResource(usize),
    RefreshCatalogue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerEffect {
    SelectionChanged,
    RefreshRequested,
}

#[derive(Debug)]
pub enum DownloadPlanError {
    CatalogueUnavailable,
    NoSelection,
    SelectionOutOfRange,
    EmptySaveDirectory,
    InvalidUrl(DownloadUrlError),
    InvalidFilename(DownloadFilenameError),
    InvalidIntegrity(IntegrityConfigError),
    InvalidSilentCommand(String),
}

impl fmt::Display for DownloadPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CatalogueUnavailable => f.write_str("online catalogue is not ready"),
            Self::NoSelection => f.write_str("no online resource is selected"),
            Self::SelectionOutOfRange => f.write_str("selected online resource no longer exists"),
            Self::EmptySaveDirectory => f.write_str("download save directory is empty"),
            Self::InvalidUrl(error) => write!(f, "{error}"),
            Self::InvalidFilename(error) => write!(f, "{error}"),
            Self::InvalidIntegrity(error) => write!(f, "{error}"),
            Self::InvalidSilentCommand(error) => {
                write!(f, "invalid silent install command: {error}")
            }
        }
    }
}

impl std::error::Error for DownloadPlanError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedSoftwareLink {
    pub id: String,
    pub name: String,
    pub effective_url: String,
    pub extraction_code: String,
}

#[derive(Clone, Debug)]
pub struct NativeDownloadController {
    state: CatalogueState,
    /// Only the catalogue fetched through LetRecovery's fixed HTTPS endpoint
    /// may opt its selected legacy entries into HTTP transport.  This is kept
    /// separate from the user's explicit compatibility switch so arbitrary or
    /// locally constructed catalogues remain HTTPS-only by default.
    trusted_remote_legacy_http: bool,
    category: ResourceCategory,
    selected_custom_system: Option<usize>,
    selected_system: Option<usize>,
    selected_software: Option<usize>,
    selected_software_category: usize,
    custom_systems: Vec<CustomSystemImageEntry>,
    systems: Vec<OnlineSystem>,
    remote_software_categories: Vec<SoftwareCategory>,
    custom_software_categories: Vec<SoftwareCategory>,
    include_official_software: bool,
    software_categories: Vec<SoftwareCategory>,
    software_link_outcomes: BTreeMap<String, SoftwareLinkProbeOutcome>,
    vmware_tools: Option<OnlineSoftware>,
}

impl Default for NativeDownloadController {
    fn default() -> Self {
        Self {
            state: CatalogueState::default(),
            trusted_remote_legacy_http: false,
            category: ResourceCategory::default(),
            selected_custom_system: None,
            selected_system: None,
            selected_software: None,
            selected_software_category: 0,
            custom_systems: Vec::new(),
            systems: Vec::new(),
            remote_software_categories: Vec::new(),
            custom_software_categories: Vec::new(),
            include_official_software: true,
            software_categories: Vec::new(),
            software_link_outcomes: BTreeMap::new(),
            vmware_tools: None,
        }
    }
}

impl NativeDownloadController {
    pub fn state(&self) -> &CatalogueState {
        &self.state
    }

    pub const fn category(&self) -> ResourceCategory {
        self.category
    }

    pub fn begin_refresh(&mut self) {
        self.state = CatalogueState::Loading;
    }

    pub fn fail_refresh(&mut self, message: impl Into<String>) {
        self.state = CatalogueState::Failed(message.into());
    }

    /// Replaces user-configured custom systems & software categories, completely excluding upstream author software.
    pub fn set_custom_master_catalog(
        &mut self,
        custom_systems: Vec<CustomSystemImageEntry>,
        categories: Vec<SoftwareCategory>,
    ) {
        self.custom_systems = custom_systems;
        self.custom_software_categories = categories;
        self.include_official_software = false;
        let active_ids: BTreeSet<String> = self
            .custom_systems
            .iter()
            .map(|sys| sys.id.clone())
            .chain(
                self.custom_software_categories
                    .iter()
                    .flat_map(|cat| cat.items.iter().map(|item| item.id.clone())),
            )
            .collect();
        self.software_link_outcomes
            .retain(|id, _| active_ids.contains(id));
        self.rebuild_combined_software_categories();
        self.clamp_selections();
    }

    pub fn reset_software_link_outcomes(&mut self) {
        self.software_link_outcomes.clear();
    }

    pub fn set_software_link_outcome(&mut self, id: String, outcome: SoftwareLinkProbeOutcome) {
        self.software_link_outcomes.insert(id, outcome);
    }

    pub fn all_software_probe_targets(&self) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for sys in &self.custom_systems {
            out.push((
                sys.id.clone(),
                sys.download_url.clone(),
                sys.extraction_code.trim().to_owned(),
            ));
        }
        for cat in &self.software_categories {
            for item in &cat.items {
                let code = item
                    .custom_spec
                    .as_ref()
                    .map(|c| c.extraction_code.trim().to_owned())
                    .unwrap_or_default();
                out.push((item.id.clone(), item.download_url.clone(), code));
            }
        }
        out
    }

    pub fn active_software_health_states(&self) -> Vec<SoftwareLinkHealth> {
        match self.category {
            ResourceCategory::CustomSystemImage => self
                .custom_systems
                .iter()
                .map(|sys| {
                    self.software_link_outcomes
                        .get(&sys.id)
                        .map(|outcome| outcome.health)
                        .unwrap_or(SoftwareLinkHealth::Checking)
                })
                .collect(),
            ResourceCategory::Software => self
                .active_software()
                .iter()
                .map(|item| {
                    self.software_link_outcomes
                        .get(&item.id)
                        .map(|outcome| outcome.health)
                        .unwrap_or(SoftwareLinkHealth::Checking)
                })
                .collect(),
            ResourceCategory::SystemImage => Vec::new(),
        }
    }

    pub fn selected_software_link(&self) -> Option<SelectedSoftwareLink> {
        match self.category {
            ResourceCategory::CustomSystemImage => {
                let idx = self.selected_custom_system?;
                let sys = self.custom_systems.get(idx)?;
                let effective_url = self
                    .software_link_outcomes
                    .get(&sys.id)
                    .map(|o| o.effective_url.clone())
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or_else(|| sys.download_url.clone());
                Some(SelectedSoftwareLink {
                    id: sys.id.clone(),
                    name: sys.display_name.clone(),
                    effective_url,
                    extraction_code: sys.extraction_code.trim().to_owned(),
                })
            }
            ResourceCategory::Software => {
                let idx = self.selected_software?;
                let item = self.active_software().get(idx)?;
                let effective_url = self
                    .software_link_outcomes
                    .get(&item.id)
                    .map(|o| o.effective_url.clone())
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or_else(|| item.download_url.clone());
                let extraction_code = item
                    .custom_spec
                    .as_ref()
                    .map(|c| c.extraction_code.trim().to_owned())
                    .unwrap_or_default();
                Some(SelectedSoftwareLink {
                    id: item.id.clone(),
                    name: item.name.clone(),
                    effective_url,
                    extraction_code,
                })
            }
            ResourceCategory::SystemImage => None,
        }
    }

    /// Replaces user-configured and locally scanned software categories without touching remote systems/PE lists.
    pub fn set_custom_software_categories(
        &mut self,
        categories: Vec<SoftwareCategory>,
        include_official: bool,
    ) {
        self.custom_software_categories = categories;
        self.include_official_software = include_official;
        self.rebuild_combined_software_categories();
        self.clamp_selections();
    }

    fn rebuild_combined_software_categories(&mut self) {
        let mut combined = self.custom_software_categories.clone();
        if self.include_official_software {
            combined.extend(self.remote_software_categories.iter().cloned());
        }
        self.software_categories = combined;
    }

    /// Replaces the visible catalogue after the existing remote loader has
    /// completed. Network access remains outside this controller.
    pub fn replace_catalogue(&mut self, config: &ConfigManager) {
        self.replace_catalogue_inner(config, false);
    }

    /// Replaces the catalogue obtained from LetRecovery's fixed HTTPS service.
    ///
    /// The service still publishes historical HTTP URLs for some Microsoft
    /// images and third-party software.  Only URLs selected verbatim from this
    /// HTTPS-delivered catalogue receive that compatibility exception; other
    /// catalogues and arbitrary URLs remain subject to the explicit opt-in.
    pub(crate) fn replace_trusted_remote_catalogue(&mut self, config: &ConfigManager) {
        self.replace_catalogue_inner(config, true);
    }

    fn replace_catalogue_inner(&mut self, config: &ConfigManager, trusted_remote: bool) {
        self.systems.clone_from(&config.systems);
        self.remote_software_categories =
            if config.software_categories.is_empty() && !config.software_list.is_empty() {
                vec![SoftwareCategory {
                    id: "legacy".into(),
                    name: "软件".into(),
                    description: String::new(),
                    items: config.software_list.clone(),
                }]
            } else {
                config.software_categories.clone()
            };
        self.trusted_remote_legacy_http = trusted_remote;
        self.vmware_tools = config.vmware_tools_entry().cloned();
        self.rebuild_combined_software_categories();
        self.clamp_selections();
        self.state = CatalogueState::Ready;
    }

    /// Returns the ordinary remote preinstallation catalogue. VMware Tools is intentionally
    /// excluded because it has its own environment-gated checkbox on the advanced-options page.
    /// Respects the user's `include_official_software` toggle and omits custom user categories so
    /// callers merging `scan_all_custom_software_categories()` never duplicate entries.
    pub fn preinstall_software_categories(&self) -> Vec<SoftwareCategory> {
        if !matches!(self.state, CatalogueState::Ready) || !self.include_official_software {
            return Vec::new();
        }
        self.remote_software_categories
            .iter()
            .filter_map(|category| {
                let items = category
                    .items
                    .iter()
                    .filter(|software| !software.vm_tools && software.silent_command.is_some())
                    .cloned()
                    .collect::<Vec<_>>();
                (!items.is_empty()).then(|| SoftwareCategory {
                    id: category.id.clone(),
                    name: category.name.clone(),
                    description: category.description.clone(),
                    items,
                })
            })
            .collect()
    }

    pub fn vmware_tools_entry(&self) -> Option<&OnlineSoftware> {
        matches!(self.state, CatalogueState::Ready)
            .then_some(self.vmware_tools.as_ref())
            .flatten()
    }

    pub fn selected_package(software: &OnlineSoftware) -> Option<SelectedSoftwarePackage> {
        let silent_command = software.silent_command.clone()?;
        Some(SelectedSoftwarePackage {
            id: software.id.clone(),
            name: software.name.clone(),
            download_url: software.download_url.clone(),
            filename: software.filename.clone(),
            silent_command,
            requires_admin: software.requires_admin,
            custom_spec: software.custom_spec.clone(),
        })
    }

    pub fn apply_intent(&mut self, intent: ControllerIntent) -> ControllerEffect {
        match intent {
            ControllerIntent::SelectCategory(category) => {
                self.category = category;
                ControllerEffect::SelectionChanged
            }
            ControllerIntent::SelectSoftwareCategory(index) => {
                self.selected_software_category = index;
                self.selected_software = None;
                ControllerEffect::SelectionChanged
            }
            ControllerIntent::SelectResource(index) => {
                *self.active_selection_mut() = Some(index);
                ControllerEffect::SelectionChanged
            }
            ControllerIntent::RefreshCatalogue => {
                self.begin_refresh();
                ControllerEffect::RefreshRequested
            }
        }
    }

    pub fn selected_index(&self) -> Option<usize> {
        match self.category {
            ResourceCategory::CustomSystemImage => self.selected_custom_system,
            ResourceCategory::SystemImage => self.selected_system,
            ResourceCategory::Software => self.selected_software,
        }
    }

    pub fn software_category_names(&self) -> Vec<String> {
        self.software_categories
            .iter()
            .map(|category| crate::utils::i18n::translate_catalogue(&category.name))
            .collect()
    }

    pub const fn selected_software_category(&self) -> usize {
        self.selected_software_category
    }

    fn active_software(&self) -> &[OnlineSoftware] {
        self.software_categories
            .get(self.selected_software_category)
            .map(|category| category.items.as_slice())
            .unwrap_or_default()
    }

    pub fn rows(&self) -> Vec<ResourceRow> {
        match self.category {
            ResourceCategory::CustomSystemImage => self
                .custom_systems
                .iter()
                .map(|system| {
                    let extraction_code = system.extraction_code.trim();
                    let code_label = if extraction_code.is_empty() {
                        "免密".to_owned()
                    } else {
                        extraction_code.to_owned()
                    };
                    let status_label = self
                        .software_link_outcomes
                        .get(&system.id)
                        .map(|outcome| outcome.detail.clone())
                        .unwrap_or_else(|| "正在检测链接...".to_owned());
                    ResourceRow {
                        name: system.display_name.clone(),
                        resource_type: code_label,
                        size: status_label,
                    }
                })
                .collect(),
            ResourceCategory::SystemImage => self
                .systems
                .iter()
                .map(|system| ResourceRow {
                    // Server catalogue text is Simplified Chinese; translate the visible row only.
                    name: crate::utils::i18n::translate_catalogue(&system.display_name),
                    resource_type: if system.is_win11 { "Win11" } else { "Win10" }.into(),
                    size: String::new(),
                })
                .collect(),
            ResourceCategory::Software => self
                .active_software()
                .iter()
                .map(|software| {
                    let extraction_code = software
                        .custom_spec
                        .as_ref()
                        .map(|spec| spec.extraction_code.trim())
                        .filter(|code| !code.is_empty());
                    let code_label = extraction_code.unwrap_or("免密").to_owned();
                    let status_label = self
                        .software_link_outcomes
                        .get(&software.id)
                        .map(|outcome| outcome.detail.clone())
                        .unwrap_or_else(|| "正在检测链接...".to_owned());
                    ResourceRow {
                        name: crate::utils::i18n::translate_catalogue(&software.name),
                        resource_type: code_label,
                        size: status_label,
                    }
                })
                .collect(),
        }
    }

    pub fn plan_selected(
        &self,
        action: DownloadAction,
        save_directory: impl AsRef<Path>,
        architecture: SoftwareArchitecture,
        allow_insecure_http: bool,
        download_threads: u8,
    ) -> Result<DownloadPlan, DownloadPlanError> {
        let can_plan_custom_offline = self.category == ResourceCategory::CustomSystemImage
            || (self.category == ResourceCategory::Software
                && !self.custom_software_categories.is_empty());
        if self.state != CatalogueState::Ready && !can_plan_custom_offline {
            return Err(DownloadPlanError::CatalogueUnavailable);
        }
        let save_directory = save_directory.as_ref();
        if save_directory.as_os_str().is_empty() {
            return Err(DownloadPlanError::EmptySaveDirectory);
        }
        let index = self
            .selected_index()
            .ok_or(DownloadPlanError::NoSelection)?;

        let allow_catalogue_http = allow_insecure_http || self.trusted_remote_legacy_http;
        let mut extraction_code = None;
        let mut is_local_custom = false;
        let (url, filename, completion_kind, sha256, md5) = match self.category {
            ResourceCategory::CustomSystemImage => {
                let system = self
                    .custom_systems
                    .get(index)
                    .ok_or(DownloadPlanError::SelectionOutOfRange)?;
                let validated = validate_download_url(&system.download_url, allow_insecure_http)
                    .map_err(DownloadPlanError::InvalidUrl)?;
                let filename = if !system.filename.trim().is_empty() {
                    validate_download_filename(system.filename.trim())
                        .map_err(DownloadPlanError::InvalidFilename)?;
                    system.filename.trim().to_string()
                } else if lr_core::lanzou_parser::is_lanzou_url(validated.as_str()) {
                    "custom_system.iso".to_string()
                } else {
                    filename_from_url(validated.as_str(), "custom_system.iso")?
                };
                extraction_code = (!system.extraction_code.trim().is_empty())
                    .then(|| system.extraction_code.trim().to_string());
                let sha256 =
                    (!system.sha256.trim().is_empty()).then(|| system.sha256.trim().to_string());
                (
                    validated.into_string(),
                    filename,
                    CompletionKind::SystemImage,
                    sha256,
                    None,
                )
            }
            ResourceCategory::SystemImage => {
                if self.state != CatalogueState::Ready {
                    return Err(DownloadPlanError::CatalogueUnavailable);
                }
                let system = self
                    .systems
                    .get(index)
                    .ok_or(DownloadPlanError::SelectionOutOfRange)?;
                let validated = validate_download_url(&system.download_url, allow_catalogue_http)
                    .map_err(DownloadPlanError::InvalidUrl)?;
                let filename = match system.filename.as_deref().filter(|value| !value.is_empty()) {
                    Some(filename) => {
                        validate_download_filename(filename)
                            .map_err(DownloadPlanError::InvalidFilename)?;
                        filename.to_string()
                    }
                    None => filename_from_url(validated.as_str(), "system.iso")?,
                };
                (
                    validated.into_string(),
                    filename,
                    CompletionKind::SystemImage,
                    system.sha256.clone(),
                    system.md5.clone(),
                )
            }
            ResourceCategory::Software => {
                let software = self
                    .active_software()
                    .get(index)
                    .ok_or(DownloadPlanError::SelectionOutOfRange)?;
                let source = select_software_source(software, architecture);
                let url_str = source.url;
                let custom_spec = software.custom_spec.as_ref();
                if let Some(spec) = custom_spec {
                    if !spec.extraction_code.trim().is_empty() {
                        extraction_code = Some(spec.extraction_code.trim().to_owned());
                    }
                    if spec.is_local {
                        is_local_custom = true;
                        validate_download_filename(&software.filename)
                            .map_err(DownloadPlanError::InvalidFilename)?;
                        (
                            url_str.to_owned(),
                            software.filename.clone(),
                            CompletionKind::CustomSoftware,
                            None,
                            None,
                        )
                    } else {
                        let validated = validate_download_url(url_str, true)
                            .map_err(DownloadPlanError::InvalidUrl)?;
                        validate_download_filename(&software.filename)
                            .map_err(DownloadPlanError::InvalidFilename)?;
                        (
                            validated.into_string(),
                            software.filename.clone(),
                            CompletionKind::CustomSoftware,
                            source.sha256.map(str::to_owned),
                            source.md5.map(str::to_owned),
                        )
                    }
                } else {
                    let validated = validate_download_url(url_str, allow_catalogue_http)
                        .map_err(DownloadPlanError::InvalidUrl)?;
                    validate_download_filename(&software.filename)
                        .map_err(DownloadPlanError::InvalidFilename)?;
                    (
                        validated.into_string(),
                        software.filename.clone(),
                        CompletionKind::Executable,
                        source.sha256.map(str::to_owned),
                        source.md5.map(str::to_owned),
                    )
                }
            }
        };

        // Hashes remain optional for compatibility with the current public catalogue.  When the
        // fixed service starts publishing them, they must not be discarded on the way to the
        // executor; a malformed declared hash is still a fail-closed configuration error.
        let integrity = select_expected_hash(sha256.as_deref(), md5.as_deref())
            .map_err(DownloadPlanError::InvalidIntegrity)?;
        let downloaded_path = save_directory.join(&filename);
        let completion = match (action, completion_kind) {
            (DownloadAction::Download, _) => DownloadCompletion::None,
            (DownloadAction::InstallAfterDownload, CompletionKind::SystemImage) => {
                DownloadCompletion::OpenSystemImage(downloaded_path)
            }
            (DownloadAction::InstallAfterDownload, CompletionKind::Executable) => {
                let software = self
                    .active_software()
                    .get(index)
                    .ok_or(DownloadPlanError::SelectionOutOfRange)?;
                if let Some(template) = software.silent_command.as_deref() {
                    lr_core::software_install::parse_silent_install_template(
                        template,
                        &downloaded_path,
                    )
                    .map_err(|error| DownloadPlanError::InvalidSilentCommand(error.to_string()))?;
                }
                DownloadCompletion::RunDownloadedInstaller {
                    path: downloaded_path,
                    silent_command: software.silent_command.clone(),
                    requires_admin: software.requires_admin,
                }
            }
            (DownloadAction::InstallAfterDownload, CompletionKind::CustomSoftware) => {
                let software = self
                    .active_software()
                    .get(index)
                    .ok_or(DownloadPlanError::SelectionOutOfRange)?;
                let package = Self::selected_package(software).ok_or_else(|| {
                    DownloadPlanError::InvalidSilentCommand(
                        "custom software missing package spec".into(),
                    )
                })?;
                DownloadCompletion::DeployCustomSoftware {
                    path: downloaded_path,
                    package: Box::new(package),
                }
            }
        };

        Ok(DownloadPlan {
            url,
            save_directory: save_directory.to_path_buf(),
            filename,
            integrity,
            completion,
            download_threads: crate::core::app_config::normalize_download_threads(download_threads),
            extraction_code,
            custom_headers: Vec::new(),
            is_local_custom,
        })
    }

    fn active_selection_mut(&mut self) -> &mut Option<usize> {
        match self.category {
            ResourceCategory::CustomSystemImage => &mut self.selected_custom_system,
            ResourceCategory::SystemImage => &mut self.selected_system,
            ResourceCategory::Software => &mut self.selected_software,
        }
    }

    fn clamp_selections(&mut self) {
        if self
            .selected_custom_system
            .is_some_and(|i| i >= self.custom_systems.len())
        {
            self.selected_custom_system = None;
        }
        if self
            .selected_system
            .is_some_and(|i| i >= self.systems.len())
        {
            self.selected_system = None;
        }
        if self.selected_software_category >= self.software_categories.len() {
            self.selected_software_category = 0;
            self.selected_software = None;
        }
        if self
            .selected_software
            .is_some_and(|i| i >= self.active_software().len())
        {
            self.selected_software = None;
        }
    }
}

#[derive(Clone, Copy)]
enum CompletionKind {
    SystemImage,
    Executable,
    CustomSoftware,
}

struct SoftwareSource<'a> {
    url: &'a str,
    sha256: Option<&'a str>,
    md5: Option<&'a str>,
}

fn select_software_source(
    software: &OnlineSoftware,
    architecture: SoftwareArchitecture,
) -> SoftwareSource<'_> {
    match architecture {
        SoftwareArchitecture::X64 => SoftwareSource {
            url: &software.download_url,
            sha256: software.sha256.as_deref(),
            md5: software.md5.as_deref(),
        },
        SoftwareArchitecture::X86 => match software.download_url_x86.as_deref() {
            Some(url) => SoftwareSource {
                url,
                sha256: software.sha256_x86.as_deref(),
                md5: software.md5_x86.as_deref(),
            },
            None => SoftwareSource {
                url: &software.download_url,
                sha256: software.sha256.as_deref(),
                md5: software.md5.as_deref(),
            },
        },
        SoftwareArchitecture::Nt5 => {
            if let Some(url) = software.download_url_nt5.as_deref() {
                SoftwareSource {
                    url,
                    sha256: software.sha256_nt5.as_deref(),
                    md5: software.md5_nt5.as_deref(),
                }
            } else if let Some(url) = software.download_url_x86.as_deref() {
                SoftwareSource {
                    url,
                    sha256: software.sha256_x86.as_deref(),
                    md5: software.md5_x86.as_deref(),
                }
            } else {
                SoftwareSource {
                    url: &software.download_url,
                    sha256: software.sha256.as_deref(),
                    md5: software.md5.as_deref(),
                }
            }
        }
    }
}

fn filename_from_url(url: &str, fallback: &str) -> Result<String, DownloadPlanError> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let filename = path
        .rsplit('/')
        .next()
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback)
        .to_string();
    validate_download_filename(&filename).map_err(DownloadPlanError::InvalidFilename)?;
    Ok(filename)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ConfigManager {
        ConfigManager {
            systems: vec![OnlineSystem {
                download_url: "https://example.com/Windows11.iso".into(),
                display_name: "Windows 11".into(),
                is_win11: true,
                filename: None,
                md5: None,
                sha256: None,
            }],
            software_list: vec![OnlineSoftware {
                id: "tool".into(),
                name: "Tool".into(),
                description: String::new(),
                update_date: String::new(),
                file_size: "1 MB".into(),
                icon_url: None,
                download_url: "https://example.com/tool-x64.exe".into(),
                download_url_x86: Some("https://example.com/tool-x86.exe".into()),
                download_url_nt5: Some("https://example.com/tool-nt5.exe".into()),
                filename: "tool.exe".into(),
                md5: None,
                sha256: None,
                md5_x86: None,
                sha256_x86: None,
                md5_nt5: None,
                sha256_nt5: None,
                version: Some("1.0".into()),
                silent_command: Some("{installer} /S".into()),
                requires_admin: true,
                vm_tools: false,
                custom_spec: None,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn system_install_plan_is_validated_and_points_to_downloaded_image() {
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config());
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let plan = controller
            .plan_selected(
                DownloadAction::InstallAfterDownload,
                r"D:\Downloads",
                SoftwareArchitecture::X64,
                false,
                16,
            )
            .unwrap();

        assert_eq!(plan.filename, "Windows11.iso");
        assert_eq!(plan.integrity, IntegrityRequirement::NotProvided);
        assert_eq!(
            plan.completion,
            DownloadCompletion::OpenSystemImage(PathBuf::from(r"D:\Downloads\Windows11.iso"))
        );
    }

    #[test]
    fn remote_install_plan_preserves_url_and_download_destination() {
        let plan = plan_remote_system_image(
            "https://example.com/install.esd?token=redacted",
            r"D:\Downloads",
            IntegrityRequirement::NotProvided,
            false,
            32,
        )
        .unwrap();
        assert_eq!(plan.filename, "install.esd");
        assert_eq!(plan.url, "https://example.com/install.esd?token=redacted");
        assert_eq!(
            plan.completion,
            DownloadCompletion::OpenSystemImage(PathBuf::from(r"D:\Downloads\install.esd"))
        );
    }

    #[test]
    fn arbitrary_remote_install_plan_rejects_http_without_opt_in() {
        assert!(plan_remote_system_image(
            "http://example.com/install.wim",
            r"D:\Downloads",
            IntegrityRequirement::NotProvided,
            false,
            16,
        )
        .is_err());

        let explicitly_allowed = plan_remote_system_image(
            "http://example.com/install.iso?token=redacted",
            r"D:\Downloads",
            IntegrityRequirement::NotProvided,
            true,
            16,
        )
        .unwrap();
        assert_eq!(
            explicitly_allowed.url,
            "http://example.com/install.iso?token=redacted"
        );
        assert_eq!(explicitly_allowed.filename, "install.iso");
    }

    #[test]
    fn declared_system_sha256_reaches_the_download_executor() {
        let mut config = config();
        config.systems[0].filename = Some("server-name.esd".into());
        config.systems[0].sha256 =
            Some("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".into());
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config);
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let plan = controller
            .plan_selected(
                DownloadAction::Download,
                r"D:\Downloads",
                SoftwareArchitecture::X64,
                false,
                16,
            )
            .unwrap();

        assert_eq!(plan.filename, "server-name.esd");
        assert!(matches!(plan.integrity, IntegrityRequirement::Required(_)));
    }

    #[test]
    fn alternate_architecture_never_reuses_the_x64_hash() {
        let mut config = config();
        config.software_list[0].sha256 =
            Some("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".into());
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config);
        controller.apply_intent(ControllerIntent::SelectCategory(ResourceCategory::Software));
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let plan = controller
            .plan_selected(
                DownloadAction::Download,
                r"D:\Downloads",
                SoftwareArchitecture::X86,
                false,
                16,
            )
            .unwrap();

        assert_eq!(plan.integrity, IntegrityRequirement::NotProvided);
    }

    #[test]
    fn software_architecture_urls_preserve_nt5_and_x86_fallbacks() {
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config());
        controller.apply_intent(ControllerIntent::SelectCategory(ResourceCategory::Software));
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let plan = controller
            .plan_selected(
                DownloadAction::Download,
                r"D:\Downloads",
                SoftwareArchitecture::Nt5,
                false,
                16,
            )
            .unwrap();
        assert_eq!(plan.url, "https://example.com/tool-nt5.exe");
        assert_eq!(plan.completion, DownloadCompletion::None);
    }

    #[test]
    fn http_requires_explicit_compatibility_opt_in() {
        let mut config = config();
        config.systems[0].download_url = "http://example.com/system.iso".into();
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config);
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let error = controller
            .plan_selected(
                DownloadAction::Download,
                r"D:\Downloads",
                SoftwareArchitecture::X64,
                false,
                16,
            )
            .unwrap_err();
        assert!(matches!(
            error,
            DownloadPlanError::InvalidUrl(DownloadUrlError::HttpRequiresOptIn)
        ));
    }

    #[test]
    fn fixed_https_catalogue_may_preserve_its_selected_legacy_http_url() {
        let mut config = config();
        config.software_list[0].download_url =
            "http://pan.yyej.com/f/example/legacy-tool.exe".into();
        let mut controller = NativeDownloadController::default();
        controller.replace_trusted_remote_catalogue(&config);
        controller.apply_intent(ControllerIntent::SelectCategory(ResourceCategory::Software));
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let plan = controller
            .plan_selected(
                DownloadAction::InstallAfterDownload,
                r"D:\Downloads",
                SoftwareArchitecture::X64,
                false,
                16,
            )
            .unwrap();

        assert_eq!(plan.url, "http://pan.yyej.com/f/example/legacy-tool.exe");
        assert_eq!(
            plan.completion,
            DownloadCompletion::RunDownloadedInstaller {
                path: PathBuf::from(r"D:\Downloads\tool.exe"),
                silent_command: Some("{installer} /S".into()),
                requires_admin: true,
            }
        );
    }

    #[test]
    fn replacing_trusted_catalogue_with_local_data_revokes_http_compatibility() {
        let mut config = config();
        config.systems[0].download_url = "http://example.com/system.iso".into();
        let mut controller = NativeDownloadController::default();
        controller.replace_trusted_remote_catalogue(&config);
        controller.replace_catalogue(&config);
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let error = controller
            .plan_selected(
                DownloadAction::Download,
                r"D:\Downloads",
                SoftwareArchitecture::X64,
                false,
                16,
            )
            .unwrap_err();
        assert!(matches!(
            error,
            DownloadPlanError::InvalidUrl(DownloadUrlError::HttpRequiresOptIn)
        ));
    }

    #[test]
    fn server_filename_cannot_escape_save_directory() {
        let mut config = config();
        config.software_list[0].filename = r"..\evil.exe".into();
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config);
        controller.apply_intent(ControllerIntent::SelectCategory(ResourceCategory::Software));
        controller.apply_intent(ControllerIntent::SelectResource(0));

        let error = controller
            .plan_selected(
                DownloadAction::Download,
                r"D:\Downloads",
                SoftwareArchitecture::X64,
                false,
                16,
            )
            .unwrap_err();
        assert!(matches!(
            error,
            DownloadPlanError::InvalidFilename(DownloadFilenameError::PathComponent)
        ));
    }

    #[test]
    fn selection_is_cleared_when_refreshed_catalogue_shrinks() {
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config());
        controller.apply_intent(ControllerIntent::SelectResource(8));
        controller.replace_catalogue(&config());
        assert_eq!(controller.selected_index(), None);
    }

    #[test]
    fn master_catalog_exposes_custom_systems_offline_and_excludes_official_software() {
        let mut controller = NativeDownloadController::default();
        controller.replace_catalogue(&config());
        controller.set_custom_master_catalog(
            vec![CustomSystemImageEntry {
                id: "custom-1".into(),
                display_name: "Win11 定制版".into(),
                os_tag: "Win11".into(),
                download_url: "https://example.lanzouo.com/iCustomSys1".into(),
                extraction_code: "6789".into(),
                filename: "Win11_Custom.iso".into(),
                sha256: String::new(),
                description: String::new(),
                enabled: true,
            }],
            vec![SoftwareCategory {
                id: "cat_browser".into(),
                name: "网页浏览器".into(),
                description: String::new(),
                items: Vec::new(),
            }],
        );

        assert!(controller.preinstall_software_categories().is_empty());
        controller.apply_intent(ControllerIntent::SelectCategory(ResourceCategory::Software));
        assert_eq!(controller.software_category_names(), vec!["网页浏览器"]);
        assert!(controller.rows().is_empty());

        controller.apply_intent(ControllerIntent::SelectCategory(
            ResourceCategory::CustomSystemImage,
        ));
        assert_eq!(controller.rows().len(), 1);
        assert_eq!(controller.rows()[0].resource_type, "6789");
        assert_eq!(controller.rows()[0].size, "正在检测链接...");
        assert_eq!(
            controller.active_software_health_states(),
            vec![SoftwareLinkHealth::Checking]
        );
        controller.apply_intent(ControllerIntent::SelectResource(0));
        let sys_link = controller.selected_software_link().unwrap();
        assert_eq!(sys_link.name, "Win11 定制版");
        assert_eq!(sys_link.extraction_code, "6789");
        assert_eq!(
            sys_link.effective_url,
            "https://example.lanzouo.com/iCustomSys1"
        );
        let plan = controller
            .plan_selected(
                DownloadAction::InstallAfterDownload,
                r"D:\Downloads",
                SoftwareArchitecture::X64,
                false,
                16,
            )
            .unwrap();
        assert_eq!(plan.extraction_code.as_deref(), Some("6789"));
        assert_eq!(plan.filename, "Win11_Custom.iso");
        assert!(matches!(
            plan.completion,
            DownloadCompletion::OpenSystemImage(_)
        ));
    }

    #[test]
    fn software_link_probe_updates_health_and_effective_url() {
        let mut controller = NativeDownloadController::default();
        let entry = crate::core::local_software_catalog::UserSoftwareEntry {
            id: "qq-1".into(),
            name: "QQ".into(),
            category: "聊天与会议".into(),
            url: "https://im.qq.com/index/#/".into(),
            extraction_code: String::new(),
            deploy_kind: lr_core::custom_software_deploy::CustomDeployKind::SmartAuto,
            custom_silent_args: String::new(),
            shortcut_target_rel: String::new(),
            create_desktop_shortcut: true,
            create_start_menu_shortcut: false,
            file_size_hint: String::new(),
        };
        let cats = crate::core::local_software_catalog::build_user_configured_categories(
            &crate::core::local_software_catalog::UserSoftwareSourcesConfig {
                include_official_source: false,
                items: vec![entry],
            },
        );
        controller.set_custom_master_catalog(Vec::new(), cats);
        controller.apply_intent(ControllerIntent::SelectCategory(ResourceCategory::Software));
        assert_eq!(
            controller.active_software_health_states(),
            vec![SoftwareLinkHealth::Checking]
        );
        assert_eq!(controller.rows()[0].resource_type, "免密");
        assert_eq!(controller.rows()[0].size, "正在检测链接...");

        controller.set_software_link_outcome(
            "qq-1".into(),
            SoftwareLinkProbeOutcome {
                health: SoftwareLinkHealth::Valid,
                effective_url: "https://im.qq.com/index/#/".into(),
                detail: "链接有效".into(),
            },
        );
        controller.apply_intent(ControllerIntent::SelectResource(0));
        assert_eq!(
            controller.active_software_health_states(),
            vec![SoftwareLinkHealth::Valid]
        );
        let selected = controller.selected_software_link().unwrap();
        assert_eq!(selected.name, "QQ");
        assert_eq!(selected.effective_url, "https://im.qq.com/index/#/");
        assert!(selected.extraction_code.is_empty());
    }
}
