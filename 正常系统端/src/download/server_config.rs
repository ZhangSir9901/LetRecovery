//! 本文件核心作用：从远程服务与微软官方 MCT 目录获取并精筛简体中文（Win7/10/11 专业版/企业版/LTSC）系统镜像与 PE 配置。
//! 服务器配置模块
//! 从远程服务器获取 PE 和系统镜像配置

use crate::{
    download::config::{
        EasyModeConfig, OnlinePE, OnlineSoftware, OnlineSystem, SoftwareCategory,
        SoftwareCategoryList,
    },
    tr,
};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

/// v4 单文件资源目录。正常情况下只需要一次 HTTP 请求。
pub const SERVER_V4_URL: &str = lr_core::branding::CATALOG_URL;

type RemoteConfigContents = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    SystemImageMode,
    HashMap<String, HashMap<String, String>>,
);

/// 服务端控制系统镜像目录来源的模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SystemImageMode {
    /// 每次启动从微软 MCT 产品目录获取当前正式版长期 ESD。
    Microsoft = 1,
    /// 只使用 v4 API 的 `data.system_images`。
    #[default]
    Api = 2,
    /// 微软官方镜像在前，随后合并 v4 API 镜像。
    MicrosoftAndApi = 3,
}

impl TryFrom<u8> for SystemImageMode {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Microsoft),
            2 => Ok(Self::Api),
            3 => Ok(Self::MicrosoftAndApi),
            _ => anyhow::bail!("unsupported system image mode: {value}"),
        }
    }
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct V4CatalogResponse {
    data: V4CatalogData,
    /// Also accept a sibling field for API deployments that merge the map at response level.
    #[serde(default)]
    i18n: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct V4CatalogData {
    pe: Vec<V4PeEntry>,
    #[serde(default)]
    system_images: Vec<V4SystemEntry>,
    easy_mode: EasyModeConfig,
    software: Vec<V4SoftwareCategory>,
    /// Optional source-text -> locale -> translation table returned alongside the v4 catalogue.
    #[serde(default)]
    i18n: Option<Value>,
    /// 1=微软官方，2=API，3=微软官方+API；缺失时必须保持模式1。
    #[serde(
        default,
        alias = "mode",
        deserialize_with = "deserialize_optional_mode"
    )]
    system_image_mode: Option<u8>,
}

fn deserialize_optional_mode<'de, D>(deserializer: D) -> std::result::Result<Option<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(number)) => number
            .as_u64()
            .and_then(|number| u8::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("system image mode must fit in u8")),
        Some(serde_json::Value::String(text)) => text
            .trim()
            .parse::<u8>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom("system image mode string must be numeric")),
        Some(_) => Err(serde::de::Error::custom(
            "system image mode must be a number or numeric string",
        )),
    }
}

#[derive(Debug, Deserialize)]
struct V4PeEntry {
    #[serde(default = "enabled_by_default")]
    enabled: bool,
    #[serde(flatten)]
    value: OnlinePE,
}

#[derive(Debug, Deserialize)]
struct V4SystemEntry {
    #[serde(default = "enabled_by_default")]
    enabled: bool,
    download_url: String,
    display_name: String,
    filename: Option<String>,
    #[serde(default)]
    md5: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    os: Option<u8>,
    #[serde(default)]
    legacy_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct V4SoftwareCategory {
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    items: Vec<OnlineSoftware>,
}

/// 远程配置
#[derive(Debug, Clone, Default)]
pub struct RemoteConfig {
    /// PE 列表内容（从服务器获取）
    pub pe_content: Option<String>,
    /// 系统镜像列表内容（从服务器获取）
    pub dl_content: Option<String>,
    /// 软件列表内容（从服务器获取）
    pub soft_content: Option<String>,
    /// 小白模式配置内容（从服务器获取）
    pub easy_content: Option<String>,
    /// 旧调用链兼容字段；v4 不再提供独立显卡驱动目录。
    pub gpu_content: Option<String>,
    /// 是否加载成功
    pub loaded: bool,
    /// 错误信息
    pub error: Option<String>,
    /// 本次目录实际采用的系统镜像来源模式。
    pub system_image_mode: SystemImageMode,
    /// Server-maintained translations for display strings supplied by the v4 catalogue.
    pub catalogue_translations: HashMap<String, HashMap<String, String>>,
}

/// Whether a TLS failure was caused by the certificate validity window, i.e. by a wrong local
/// clock: Schannel `CERT_E_EXPIRED` (0x800B0101, reported as os error -2146762495) or the rustls
/// "not valid yet" / "expired" certificate errors.
fn is_clock_related_tls_error(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    [
        "-2146762495",
        "0x800b0101",
        "certificate not valid yet",
        "certificate expired",
        "not valid before",
        "not valid after",
        "证书不在有效期内",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

impl RemoteConfig {
    /// 从服务器加载配置
    ///
    /// 只读取固定的 v4 单文件目录。请求或解析失败时直接返回错误，
    /// 不再静默回退到旧版 v2 多文件目录。
    pub fn load_from_server() -> Self {
        let mut config = RemoteConfig::default();

        // 尝试加载配置
        let fetched = match Self::fetch_config() {
            Err(error) if is_clock_related_tls_error(&format!("{error:#}")) => {
                Self::fetch_after_time_sync(error)
            }
            result => result,
        };
        match fetched {
            Ok((
                pe_content,
                dl_content,
                soft_content,
                easy_content,
                gpu_content,
                system_image_mode,
                catalogue_translations,
            )) => {
                config.pe_content = pe_content;
                config.dl_content = dl_content;
                config.soft_content = soft_content;
                config.easy_content = easy_content;
                config.gpu_content = gpu_content;
                config.system_image_mode = system_image_mode;
                config.catalogue_translations = catalogue_translations;
                config.loaded = true;
                log::info!("远程配置加载成功");
            }
            Err(e) => {
                config.error = Some(format!("{e:#}"));
                config.loaded = false;
                log::warn!("远程配置加载失败: {e:#}");
            }
        }

        config
    }

    /// 并行获取 v4 单文件目录与微软官方 MCT 商业版目录。
    fn fetch_config() -> Result<RemoteConfigContents> {
        let (v4_result, mct_result) = std::thread::scope(|scope| {
            let mct_handle = scope.spawn(crate::download::microsoft_catalog::fetch_current_systems);
            let v4_handle = scope.spawn(Self::fetch_v4_with_fallback);
            let mct = mct_handle
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("Microsoft MCT fetch thread panicked")));
            let v4 = v4_handle
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("v4 catalogue fetch thread panicked")));
            (v4, mct)
        });

        let official_systems = match mct_result {
            Ok(list) => list,
            Err(error) => {
                log::warn!(
                    "微软官方 MCT 商业版目录暂时不可用，继续使用精筛后的 API 目录: {error:#}"
                );
                Vec::new()
            }
        };

        let mut contents = match v4_result {
            Ok(contents) => contents,
            Err(v4_error) => {
                let err_text = format!("{v4_error:#}");
                if !is_clock_related_tls_error(&err_text) && !official_systems.is_empty() {
                    let curated = curate_official_system_images(official_systems, Vec::new());
                    if !curated.is_empty() {
                        log::warn!(
                            "v4 目录暂时不可用（{err_text}），已降级为纯微软官方商业版系统目录（{} 条）",
                            curated.len()
                        );
                        let dl_json = serde_json::to_string(&curated)
                            .context("serialize official system image catalogue")?;
                        return Ok((
                            None,
                            Some(dl_json),
                            None,
                            None,
                            None,
                            SystemImageMode::Microsoft,
                            HashMap::new(),
                        ));
                    }
                }
                return Err(v4_error);
            }
        };

        let api_systems = contents
            .1
            .as_deref()
            .map(crate::download::config::ConfigManager::parse_system_list)
            .unwrap_or_default();
        let _mode = contents.5;
        let resolved_systems = curate_official_system_images(official_systems, api_systems);
        if resolved_systems.is_empty() {
            anyhow::bail!("{}", tr!("系统镜像目录为空"));
        }
        contents.1 = Some(
            serde_json::to_string(&resolved_systems)
                .context("serialize resolved system image catalogue")?,
        );
        log::info!("远程资源目录已通过 v4 与微软 MCT 并发加载完成");
        Ok(contents)
    }

    fn fetch_v4_with_fallback() -> Result<RemoteConfigContents> {
        let native_client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .context(tr!("创建 HTTP 客户端失败"))?;

        match Self::fetch_v4_config(&native_client) {
            Ok(contents) => Ok(contents),
            Err(native_error) => {
                // Windows 7 frequently has a stale WinHTTP/IE proxy or a Schannel installation
                // without a currently usable TLS credential chain. This retry is deliberately
                // limited to LetRecovery's fixed HTTPS catalogue: it bypasses the machine proxy
                // and uses the bundled WebPKI root set, without weakening certificate checks or
                // changing the transport policy for user-provided URLs.
                log::warn!(
                    "系统 TLS/代理路径无法读取固定 v4 目录，改用直连 Rustls 重试: {native_error:#}"
                );
                let direct_client = reqwest::blocking::Client::builder()
                    .use_rustls_tls()
                    .no_proxy()
                    .timeout(std::time::Duration::from_secs(10))
                    .build()
                    .context(tr!("创建兼容 HTTP 客户端失败"))?;
                Self::fetch_v4_config(&direct_client).map_err(|direct_error| {
                    anyhow::anyhow!(
                        "{}; system TLS/proxy error: {native_error:#}; direct rustls error: {direct_error:#}",
                        tr!("v4 远程资源目录不可用")
                    )
                })
            }
        }
    }

    /// A certificate that is "not yet valid" or "expired" almost always means the local clock is
    /// wrong (a VM resumed from an old snapshot, an empty CMOS battery). Synchronise the clock once
    /// and fetch once more; when that is impossible, report exactly why instead of a bare TLS error.
    fn fetch_after_time_sync(first: anyhow::Error) -> Result<RemoteConfigContents> {
        log::warn!(
            "远程配置的 HTTPS 证书有效期校验失败，系统时间可能不正确，正在同步时间后重试一次: {first:#}"
        );
        let sync = crate::core::tool_time_sync::sync_time_to_beijing();
        if !sync.success {
            anyhow::bail!(
                "系统时间可能不正确（HTTPS 证书有效期校验失败），自动同步时间也失败：{}。请手动校准系统时间后重试。原始错误：{first:#}",
                sync.message
            );
        }
        log::info!(
            "系统时间已同步（{} -> {}），重新获取远程配置",
            sync.old_time.as_deref().unwrap_or("?"),
            sync.new_time.as_deref().unwrap_or("?")
        );
        Self::fetch_config().map_err(|retry| {
            anyhow::anyhow!(
                "系统时间已同步，但重新获取远程配置仍失败：{retry:#}；同步前的错误：{first:#}"
            )
        })
    }

    fn fetch_v4_config(client: &reqwest::blocking::Client) -> Result<RemoteConfigContents> {
        log::info!("请求 v4 服务器配置: {}", SERVER_V4_URL);
        let response = client
            .get(SERVER_V4_URL)
            .send()
            .context(tr!("请求服务器配置失败"))?;

        if !response.status().is_success() {
            anyhow::bail!("{}", tr!("服务器返回错误状态码: {}", response.status()));
        }

        let catalog: V4CatalogResponse = response.json().context(tr!("解析服务器响应失败"))?;
        Self::v4_catalog_to_contents(catalog)
    }

    fn v4_catalog_to_contents(catalog: V4CatalogResponse) -> Result<RemoteConfigContents> {
        let catalogue_translations =
            parse_catalogue_translations(catalog.data.i18n.as_ref().or(catalog.i18n.as_ref()));
        let mode = SystemImageMode::try_from(
            catalog
                .data
                .system_image_mode
                .unwrap_or(SystemImageMode::Api as u8),
        )?;
        let pe_list: Vec<OnlinePE> = catalog
            .data
            .pe
            .into_iter()
            .filter(|entry| entry.enabled)
            .map(|entry| entry.value)
            .collect();
        let system_list: Vec<OnlineSystem> = catalog
            .data
            .system_images
            .into_iter()
            .filter(|entry| entry.enabled)
            .map(|entry| OnlineSystem {
                download_url: entry.download_url,
                display_name: entry.display_name,
                is_win11: entry.os == Some(11)
                    || entry
                        .legacy_type
                        .as_deref()
                        .is_some_and(|value| value.eq_ignore_ascii_case("win11")),
                filename: entry.filename,
                md5: entry.md5,
                sha256: entry.sha256,
            })
            .collect();
        if pe_list.is_empty() {
            anyhow::bail!("v4 catalogue must contain an enabled PE entry");
        }
        if matches!(mode, SystemImageMode::Api) && system_list.is_empty() {
            anyhow::bail!("system image mode 2 requires an enabled API system image entry");
        }

        let categories: Vec<SoftwareCategory> = catalog
            .data
            .software
            .into_iter()
            .map(|entry| SoftwareCategory {
                id: entry.id,
                name: entry.name,
                description: entry.description,
                items: entry.items,
            })
            .filter(|entry| !entry.items.is_empty())
            .collect();

        let pe_content = serde_json::to_string(&pe_list).context("serialize v4 PE catalogue")?;
        let dl_content =
            serde_json::to_string(&system_list).context("serialize v4 system catalogue")?;
        let soft_content = serde_json::to_string(&SoftwareCategoryList { categories })
            .context("serialize v4 software catalogue")?;
        let easy_content = serde_json::to_string(&catalog.data.easy_mode)
            .context("serialize v4 easy-mode catalogue")?;

        Ok((
            Some(pe_content),
            Some(dl_content),
            Some(soft_content),
            Some(easy_content),
            None,
            mode,
            catalogue_translations,
        ))
    }
}

const CATALOGUE_I18N_MAX_ENTRIES: usize = 4096;
const CATALOGUE_I18N_MAX_TEXT_BYTES: usize = 4096;
const CATALOGUE_I18N_LOCALES: [&str; 5] = ["en-US", "de-DE", "fr-FR", "ja-JP", "ko-KR"];

/// Invalid optional translation rows are ignored so a bad i18n field cannot make the core v4
/// resource catalogue unavailable.
fn parse_catalogue_translations(value: Option<&Value>) -> HashMap<String, HashMap<String, String>> {
    let Some(entries) = value.and_then(Value::as_object) else {
        if value.is_some() {
            log::warn!("v4 catalogue i18n field is not an object; translations ignored");
        }
        return HashMap::new();
    };
    let mut translations = HashMap::new();
    for (source, locale_values) in entries.iter().take(CATALOGUE_I18N_MAX_ENTRIES) {
        if source.trim().is_empty() || source.len() > CATALOGUE_I18N_MAX_TEXT_BYTES {
            continue;
        }
        let Some(locale_values) = locale_values.as_object() else {
            continue;
        };
        let mut locales = HashMap::new();
        for (locale, translated) in locale_values {
            if !CATALOGUE_I18N_LOCALES
                .iter()
                .any(|supported| supported.eq_ignore_ascii_case(locale))
            {
                continue;
            }
            let Some(translated) = translated.as_str() else {
                continue;
            };
            if translated.trim().is_empty() || translated.len() > CATALOGUE_I18N_MAX_TEXT_BYTES {
                continue;
            }
            locales.insert(locale.clone(), translated.to_owned());
        }
        if !locales.is_empty() {
            translations.insert(source.clone(), locales);
        }
    }
    if entries.len() > CATALOGUE_I18N_MAX_ENTRIES {
        log::warn!("v4 catalogue i18n has too many entries; excess rows ignored");
    }
    translations
}

#[allow(dead_code)]
fn merge_system_images(official: Vec<OnlineSystem>, api: Vec<OnlineSystem>) -> Vec<OnlineSystem> {
    let mut merged = Vec::with_capacity(official.len() + api.len());
    for system in official.into_iter().chain(api) {
        let url_identity = system
            .download_url
            .split(['?', '#'])
            .next()
            .unwrap_or(&system.download_url)
            .to_ascii_lowercase();
        let display_identity = system.display_name.trim().to_ascii_lowercase();
        let duplicate = merged.iter().any(|existing: &OnlineSystem| {
            existing
                .display_name
                .trim()
                .eq_ignore_ascii_case(&display_identity)
                && existing
                    .download_url
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(&existing.download_url)
                    .eq_ignore_ascii_case(&url_identity)
        });
        if !duplicate {
            merged.push(system);
        }
    }
    merged
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CuratedOsGen {
    Win11,
    Win10,
    Win7,
}

impl CuratedOsGen {
    const fn rank(self) -> u8 {
        match self {
            Self::Win11 => 3,
            Self::Win10 => 2,
            Self::Win7 => 1,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Win11 => "Windows 11",
            Self::Win10 => "Windows 10",
            Self::Win7 => "Windows 7",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReleaseSortKey {
    major_year: u32,
    sub_rank: u8,
}

fn detect_curated_os_gen(system: &OnlineSystem) -> Option<CuratedOsGen> {
    let name_lower = system.display_name.to_ascii_lowercase();
    let file_lower = system
        .filename
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let url_lower = system.download_url.to_ascii_lowercase();

    for forbidden in [
        "server",
        "服务器",
        "windows 8",
        "win8",
        "windows 8.1",
        "win8.1",
        "vista",
        "windows xp",
        "winxp",
    ] {
        if name_lower.contains(forbidden) || file_lower.contains(forbidden) {
            return None;
        }
    }

    if system.is_win11 || name_lower.contains("windows 11") || name_lower.contains("win11") {
        Some(CuratedOsGen::Win11)
    } else if name_lower.contains("windows 7")
        || name_lower.contains("win7")
        || file_lower.contains("windows_7")
    {
        Some(CuratedOsGen::Win7)
    } else if name_lower.contains("windows 10")
        || name_lower.contains("win10")
        || file_lower.contains("windows_10")
        || url_lower.contains(".esd")
    {
        Some(CuratedOsGen::Win10)
    } else {
        None
    }
}

fn is_simplified_chinese_target_arch(system: &OnlineSystem) -> Option<&'static str> {
    let name_lower = system.display_name.to_ascii_lowercase();
    let file_lower = system
        .filename
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let url_lower = system.download_url.to_ascii_lowercase();

    for bad_locale in [
        "en-us", "en_us", "zh-tw", "zh_tw", "zh-hk", "zh_hk", "ja-jp", "ko-kr", "de-de", "fr-fr",
        "ru-ru", "_cht_", "_eng_", "繁体", "英文", "日语", "韩语", "arm64", "a64fre",
    ] {
        if name_lower.contains(bad_locale)
            || file_lower.contains(bad_locale)
            || url_lower.contains(bad_locale)
        {
            return None;
        }
    }

    if (file_lower.ends_with(".esd") || url_lower.ends_with(".esd"))
        && !file_lower.contains("zh-cn")
        && !url_lower.contains("zh-cn")
    {
        return None;
    }

    if file_lower.contains("x86fre")
        || file_lower.contains("_x86_")
        || url_lower.contains("x86fre")
        || name_lower.contains("x86")
        || name_lower.contains("32位")
    {
        Some("x86")
    } else {
        Some("x64")
    }
}

fn is_allowed_curated_edition(system: &OnlineSystem) -> bool {
    let name_lower = system.display_name.to_ascii_lowercase();
    let file_lower = system
        .filename
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let url_lower = system.download_url.to_ascii_lowercase();

    for excluded in [
        "消费者",
        "家庭",
        "工作站",
        "教育",
        "旗舰",
        "评估",
        "初级",
        "标准版",
        "数据中心",
        "consumer",
        "workstation",
        "education",
        "ultimate",
        "starter",
        "evaluation",
    ] {
        if name_lower.contains(excluded) {
            return false;
        }
    }

    for excluded_file in [
        "clientchina_ret",
        "clientcombinedchina",
        "_eval_",
        "eval_x64",
        "eval_x86",
        "server",
    ] {
        if file_lower.contains(excluded_file) || url_lower.contains(excluded_file) {
            return false;
        }
    }

    name_lower.contains("专业")
        || name_lower.contains("企业")
        || name_lower.contains("批量许可")
        || name_lower.contains("ltsc")
        || name_lower.contains("ltsb")
        || name_lower.contains("professional")
        || name_lower.contains("enterprise")
        || file_lower.contains("clientbusiness_vol")
        || url_lower.contains("clientbusiness_vol")
}

fn extract_release_tag(system: &OnlineSystem) -> String {
    let file_lower = system
        .filename
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let name_upper = system.display_name.to_ascii_uppercase();

    for token in name_upper.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() == 4
            && token.as_bytes()[0].is_ascii_digit()
            && token.as_bytes()[1].is_ascii_digit()
            && token.as_bytes()[2] == b'H'
            && matches!(token.as_bytes()[3], b'1' | b'2')
        {
            return token.to_owned();
        }
        if matches!(token, "2004" | "1909" | "1903" | "1809" | "1803" | "1709") {
            return token.to_owned();
        }
        if (name_upper.contains("LTSC") || name_upper.contains("LTSB"))
            && matches!(token, "2024" | "2021" | "2019" | "2016" | "2015")
        {
            return format!("LTSC {token}");
        }
    }

    for token in file_lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.len() == 4
            && token.as_bytes()[0].is_ascii_digit()
            && token.as_bytes()[1].is_ascii_digit()
            && token.as_bytes()[2] == b'h'
            && matches!(token.as_bytes()[3], b'1' | b'2')
        {
            return token.to_ascii_uppercase();
        }
    }

    if let Some(build) = file_lower
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
    {
        return match build {
            26_300..=26_399 => "26H2".to_owned(),
            26_200..=26_299 => "25H2".to_owned(),
            26_100..=26_199 => "24H2".to_owned(),
            22_631..=22_699 => "23H2".to_owned(),
            22_621..=22_630 => "22H2".to_owned(),
            22_000..=22_620 => "21H2".to_owned(),
            19_045 => "22H2".to_owned(),
            19_044 => "21H2".to_owned(),
            19_041 => "2004".to_owned(),
            18_363 => "1909".to_owned(),
            17_763 => "1809".to_owned(),
            16_299 => "1709".to_owned(),
            _ => format!("B{build}"),
        };
    }

    if name_upper.contains("SP1") || file_lower.contains("sp1") {
        return "SP1".to_owned();
    }
    String::new()
}

fn release_sort_key(release: &str) -> ReleaseSortKey {
    let r = release.trim().to_ascii_uppercase();
    if let Some(year_str) = r.strip_prefix("LTSC ") {
        let year = year_str.parse::<u32>().unwrap_or(0);
        return ReleaseSortKey {
            major_year: year,
            sub_rank: 0,
        };
    }
    if r.len() == 4 && r.as_bytes()[2] == b'H' {
        let yy = r[..2].parse::<u32>().unwrap_or(0);
        let half = r[3..4].parse::<u8>().unwrap_or(0);
        return ReleaseSortKey {
            major_year: 2000 + yy,
            sub_rank: half * 10,
        };
    }
    match r.as_str() {
        "2004" => ReleaseSortKey {
            major_year: 2020,
            sub_rank: 5,
        },
        "1909" => ReleaseSortKey {
            major_year: 2019,
            sub_rank: 20,
        },
        "1903" => ReleaseSortKey {
            major_year: 2019,
            sub_rank: 10,
        },
        "1809" => ReleaseSortKey {
            major_year: 2018,
            sub_rank: 20,
        },
        "1803" => ReleaseSortKey {
            major_year: 2018,
            sub_rank: 10,
        },
        "1709" => ReleaseSortKey {
            major_year: 2017,
            sub_rank: 20,
        },
        "SP1" => ReleaseSortKey {
            major_year: 2011,
            sub_rank: 1,
        },
        _ => ReleaseSortKey {
            major_year: 0,
            sub_rank: 0,
        },
    }
}

/// 合并微软官方商业版与上游目录，仅保留简体中文 Win7/Win10/Win11 的专业版、企业版和 LTSC，
/// 彻底剔除消费者版、服务器版、工作站版，并用同代 CLIENTBUSINESS_VOL 取代 CLIENTCONSUMER_RET。
pub(crate) fn curate_official_system_images(
    official: Vec<OnlineSystem>,
    api: Vec<OnlineSystem>,
) -> Vec<OnlineSystem> {
    struct Candidate {
        system: OnlineSystem,
        os_gen: CuratedOsGen,
        release: String,
        arch: &'static str,
        is_business_vol: bool,
        is_ltsc: bool,
        from_official: bool,
    }

    let mut candidates = Vec::new();
    for (from_official, system) in official
        .into_iter()
        .map(|s| (true, s))
        .chain(api.into_iter().map(|s| (false, s)))
    {
        let Some(os_gen) = detect_curated_os_gen(&system) else {
            continue;
        };
        let Some(arch) = is_simplified_chinese_target_arch(&system) else {
            continue;
        };
        if !is_allowed_curated_edition(&system) {
            continue;
        }
        let release = extract_release_tag(&system);
        let file_lower = system
            .filename
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let url_lower = system.download_url.to_ascii_lowercase();
        let name_lower = system.display_name.to_ascii_lowercase();
        let is_business_vol =
            file_lower.contains("clientbusiness_vol") || url_lower.contains("clientbusiness_vol");
        let is_ltsc = name_lower.contains("ltsc")
            || name_lower.contains("ltsb")
            || file_lower.contains("ltsc")
            || file_lower.contains("ltsb");

        candidates.push(Candidate {
            system,
            os_gen,
            release,
            arch,
            is_business_vol,
            is_ltsc,
            from_official,
        });
    }

    let business_keys: std::collections::BTreeSet<(u8, String, &'static str)> = candidates
        .iter()
        .filter(|c| c.is_business_vol && !c.release.is_empty())
        .map(|c| (c.os_gen.rank(), c.release.clone(), c.arch))
        .collect();

    let mut kept = Vec::new();
    for mut c in candidates {
        if !c.is_business_vol && !c.is_ltsc && !c.release.is_empty() {
            let file_lower = c
                .system
                .filename
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let url_lower = c.system.download_url.to_ascii_lowercase();
            let is_consumer_pkg = file_lower.contains("clientconsumer_ret")
                || url_lower.contains("clientconsumer_ret");
            if is_consumer_pkg
                && business_keys.contains(&(c.os_gen.rank(), c.release.clone(), c.arch))
            {
                continue;
            }
        }

        if !c.from_official {
            let clean_rel = if c.release.is_empty() {
                String::new()
            } else {
                format!(" {}", c.release)
            };
            if c.is_ltsc {
                if !c.system.display_name.contains("简体中文") {
                    c.system.display_name =
                        format!("{}（简体中文 {}）", c.system.display_name.trim(), c.arch);
                }
            } else if c.is_business_vol {
                c.system.display_name = format!(
                    "{}{} 专业版 / 企业版（简体中文 {}）",
                    c.os_gen.label(),
                    clean_rel,
                    c.arch
                );
            } else if !c.system.display_name.contains("简体中文") {
                c.system.display_name =
                    format!("{}（简体中文 {}）", c.system.display_name.trim(), c.arch);
            }
        }

        kept.push(c);
    }

    kept.sort_by(|a, b| {
        b.os_gen
            .rank()
            .cmp(&a.os_gen.rank())
            .then_with(|| release_sort_key(&b.release).cmp(&release_sort_key(&a.release)))
            .then_with(|| (b.arch == "x64").cmp(&(a.arch == "x64")))
            .then_with(|| b.from_official.cmp(&a.from_official))
            .then_with(|| b.is_business_vol.cmp(&a.is_business_vol))
    });

    let mut result: Vec<OnlineSystem> = Vec::with_capacity(kept.len());
    let mut seen_urls = std::collections::BTreeSet::new();
    let mut seen_slots = std::collections::BTreeSet::new();
    for c in kept {
        let url_key = c
            .system
            .download_url
            .split(['?', '#'])
            .next()
            .unwrap_or(&c.system.download_url)
            .to_ascii_lowercase();
        if !seen_urls.insert(url_key) {
            continue;
        }
        if !c.release.is_empty() {
            let slot_key = (c.os_gen.rank(), c.release.clone(), c.arch, c.is_ltsc);
            if !seen_slots.insert(slot_key) {
                continue;
            }
        }
        result.push(c.system);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::download::config::ConfigManager;

    const V4_FIXTURE: &str = r#"
    {
      "data": {
        "pe": [
          {
            "download_url": "https://example.com/LetRecovery_PE.wim",
            "display_name": "LetRecovery PE",
            "filename": "LetRecovery_PE.wim",
            "md5": "900150983CD24FB0D6963F7D28E17F72",
            "sha256": "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
            "enabled": true
          }
        ],
        "system_images": [
          {
            "download_url": "https://example.com/windows-11.esd",
            "display_name": "Windows 11",
            "legacy_type": "Win11",
            "filename": "windows-11.esd",
            "os": 11,
            "enabled": true
          },
          {
            "download_url": "https://example.com/disabled.esd",
            "display_name": "Disabled",
            "legacy_type": "Win10",
            "filename": "disabled.esd",
            "os": 10,
            "enabled": false
          }
        ],
        "easy_mode": {
          "system": [
            {
              "Windows 11": {
                "os_logo": "LOGO_WINDOWS11",
                "os_download": "https://example.com/windows-11.esd",
                "volume": [{"number": 1, "name": "Professional"}]
              }
            }
          ]
        },
        "software": [
          {
            "id": "utility",
            "name": "常用软件",
            "description": "常用工具集合",
            "count": 1,
            "items": [{
              "id": "tool",
              "name": "工具",
              "description": "工具描述",
              "download_url": "https://example.com/tool.exe",
              "filename": "tool.exe",
              "version": "1.0",
              "silent_command": "\"{installer}\" /S",
            "requires_admin": true
            ,"vm_tools": false
            }]
          }
        ],
        "system_image_mode": 2,
        "i18n": {
          "常用软件": {"en-US": "Common software"},
          "工具": {"en-US": "Utility"},
          "工具描述": {"en-US": "A utility application"}
        }
      }
    }
    "#;

    #[test]
    fn certificate_validity_failures_are_recognised_as_clock_problems() {
        let schannel = "client error (Connect): (os error -2146762495)";
        let schannel_zh = "要求的证书不在有效期内。";
        let rustls_not_yet = "invalid peer certificate: certificate not valid yet";
        let rustls_expired = "invalid peer certificate: certificate expired";
        let dns = "dns error: No such host is known. (os error 11001)";
        let issuer = "invalid peer certificate: UnknownIssuer";
        for clock in [schannel, schannel_zh, rustls_not_yet, rustls_expired] {
            assert!(is_clock_related_tls_error(clock), "{clock}");
        }
        for other in [dns, issuer] {
            assert!(!is_clock_related_tls_error(other), "{other}");
        }
    }

    #[test]
    fn v4_catalogue_maps_categories_and_silent_install_metadata() {
        let catalog: V4CatalogResponse = serde_json::from_str(V4_FIXTURE).unwrap();
        let (pe, systems, software, easy, gpu, mode, i18n) =
            RemoteConfig::v4_catalog_to_contents(catalog).unwrap();
        assert_eq!(mode, SystemImageMode::Api);
        assert_eq!(
            i18n.get("常用软件")
                .and_then(|locales| locales.get("en-US")),
            Some(&"Common software".to_owned())
        );

        let pe_content = pe.unwrap();
        let systems_content = systems.unwrap();
        let pe = ConfigManager::parse_pe_list(&pe_content);
        assert_eq!(pe.len(), 1);
        assert_eq!(
            pe[0].sha256.as_deref(),
            Some("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
        );

        let systems = ConfigManager::parse_system_list(&systems_content);
        assert_eq!(systems.len(), 1);
        assert_eq!(systems[0].display_name, "Windows 11");

        let manager = ConfigManager::load_from_content_full_with_gpu(
            Some(&systems_content),
            Some(&pe_content),
            software.as_deref(),
            easy.as_deref(),
            gpu.as_deref(),
        );
        assert_eq!(manager.software_list.len(), 1);
        assert_eq!(manager.software_categories.len(), 1);
        assert_eq!(manager.software_categories[0].name, "常用软件");
        assert_eq!(manager.software_list[0].name, "工具");
        assert_eq!(
            manager.software_list[0].silent_command.as_deref(),
            Some("\"{installer}\" /S")
        );
        assert!(manager.software_list[0].requires_admin);
        assert!(!manager.software_list[0].vm_tools);
        assert!(manager.gpu_driver_list.is_empty());
        assert_eq!(
            manager
                .easy_mode_config
                .as_ref()
                .unwrap()
                .get_systems()
                .len(),
            1
        );
    }

    #[test]
    fn system_image_mode_defaults_to_api_when_absent() {
        let mut value: serde_json::Value = serde_json::from_str(V4_FIXTURE).unwrap();
        value["data"]
            .as_object_mut()
            .unwrap()
            .remove("system_image_mode");
        let catalog: V4CatalogResponse = serde_json::from_value(value).unwrap();
        assert_eq!(
            RemoteConfig::v4_catalog_to_contents(catalog).unwrap().5,
            SystemImageMode::Api
        );
    }

    #[test]
    fn default_api_mode_requires_an_api_system_image() {
        let mut value: serde_json::Value = serde_json::from_str(V4_FIXTURE).unwrap();
        value["data"]
            .as_object_mut()
            .unwrap()
            .remove("system_images");
        let catalog: V4CatalogResponse = serde_json::from_value(value).unwrap();
        assert!(RemoteConfig::v4_catalog_to_contents(catalog).is_err());
    }

    #[test]
    fn invalid_system_image_mode_is_rejected() {
        let mut value: serde_json::Value = serde_json::from_str(V4_FIXTURE).unwrap();
        value["data"]["system_image_mode"] = serde_json::json!(9);
        let catalog: V4CatalogResponse = serde_json::from_value(value).unwrap();
        assert!(RemoteConfig::v4_catalog_to_contents(catalog).is_err());
    }

    #[test]
    fn invalid_optional_i18n_rows_are_ignored_without_rejecting_the_catalogue() {
        let mut value: serde_json::Value = serde_json::from_str(V4_FIXTURE).unwrap();
        value["data"]["i18n"] = serde_json::json!({
            "valid": {"en-US": "Valid"},
            "empty": {"en-US": " "},
            "unsupported": {"zh-CN": "不应出现"},
            "wrong-type": {"en-US": 42},
            "bad-row": "not a locale map"
        });
        let catalog: V4CatalogResponse = serde_json::from_value(value).unwrap();
        let translations = RemoteConfig::v4_catalog_to_contents(catalog).unwrap().6;
        assert_eq!(translations.len(), 1);
        assert_eq!(translations["valid"]["en-US"], "Valid");
    }

    #[test]
    fn mode_two_requires_an_api_system_image() {
        let mut value: serde_json::Value = serde_json::from_str(V4_FIXTURE).unwrap();
        value["data"]["system_image_mode"] = serde_json::json!(2);
        value["data"]["system_images"] = serde_json::json!([]);
        let catalog: V4CatalogResponse = serde_json::from_value(value).unwrap();
        assert!(RemoteConfig::v4_catalog_to_contents(catalog).is_err());
    }

    #[test]
    fn mode_three_merges_official_and_api_without_exact_duplicates() {
        let official = OnlineSystem {
            download_url: "http://dl.delivery.mp.microsoft.com/files/windows.esd".into(),
            display_name: "Windows 11 25H2 官方原版".into(),
            is_win11: true,
            filename: Some("windows.esd".into()),
            md5: None,
            sha256: None,
        };
        let mut duplicate = official.clone();
        duplicate.download_url =
            "http://dl.delivery.mp.microsoft.com/files/windows.esd?ignored=one".into();
        let api_only = OnlineSystem {
            download_url: "https://example.com/windows.esd".into(),
            display_name: "Windows 11 专业版".into(),
            is_win11: true,
            filename: Some("windows.esd".into()),
            md5: None,
            sha256: None,
        };
        let merged = merge_system_images(vec![official], vec![duplicate, api_only]);
        assert_eq!(merged.len(), 2);
        assert!(merged[0].display_name.contains("25H2"));
        assert_eq!(merged[1].display_name, "Windows 11 专业版");
    }

    #[test]
    fn curate_filters_consumers_servers_workstations_and_prefers_business_vol() {
        let official = vec![
            OnlineSystem {
                download_url: "http://dl.delivery.mp.microsoft.com/files/26300_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into(),
                display_name: "Windows 11 26H2 专业版 / 企业版（简体中文 x64，5.60 GB）".into(),
                is_win11: true,
                filename: Some("26300.9974_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "http://dl.delivery.mp.microsoft.com/files/26100_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into(),
                display_name: "Windows 11 24H2 专业版 / 企业版（简体中文 x64，5.50 GB）".into(),
                is_win11: true,
                filename: Some("26100.4349_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "http://dl.delivery.mp.microsoft.com/files/19045_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into(),
                display_name: "Windows 10 22H2 专业版 / 企业版（简体中文 x64，3.90 GB）".into(),
                is_win11: false,
                filename: Some("19045.3803_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
        ];
        let api = vec![
            OnlineSystem {
                download_url: "http://dl.delivery.mp.microsoft.com/files/26200_CLIENTCONSUMER_RET_x64FRE_zh-cn.esd".into(),
                display_name: "Windows 11 25H2 消费者版".into(),
                is_win11: true,
                filename: Some("26200.7462_CLIENTCONSUMER_RET_x64FRE_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "http://dl.delivery.mp.microsoft.com/files/26200_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into(),
                display_name: "Windows 11 25H2 批量许可版".into(),
                is_win11: true,
                filename: Some("26200.7462_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "http://dl.delivery.mp.microsoft.com/files/26100_CLIENTCONSUMER_RET_x64FRE_zh-cn.esd".into(),
                display_name: "Windows 11 24H2 专业版".into(),
                is_win11: true,
                filename: Some("26100.4349_CLIENTCONSUMER_RET_x64FRE_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "https://example.com/win_server_2022.esd".into(),
                display_name: "Windows Server 2022".into(),
                is_win11: false,
                filename: Some("server2022_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "https://example.com/win11_workstation.esd".into(),
                display_name: "Windows 11 专业工作站版".into(),
                is_win11: true,
                filename: Some("win11_workstation_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "https://example.com/win10_ltsc_2021.esd".into(),
                display_name: "Windows 10 企业版 LTSC 2021".into(),
                is_win11: false,
                filename: Some("19044_ltsc_2021_x64_zh-cn.esd".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "https://example.com/win7_pro.wim".into(),
                display_name: "Windows 7 SP1 专业版".into(),
                is_win11: false,
                filename: Some("win7_sp1_pro_x64_zh-cn.wim".into()),
                md5: None,
                sha256: None,
            },
            OnlineSystem {
                download_url: "http://dl.delivery.mp.microsoft.com/files/19044_CLIENTCONSUMER_RET_x64FRE_en-us.esd".into(),
                display_name: "Windows 10 21H2 专业版 English".into(),
                is_win11: false,
                filename: Some("19044.1288_CLIENTCONSUMER_RET_x64FRE_en-us.esd".into()),
                md5: None,
                sha256: None,
            },
        ];

        let curated = curate_official_system_images(official, api);
        let names: Vec<&str> = curated.iter().map(|s| s.display_name.as_str()).collect();
        assert_eq!(names.len(), 6);
        assert!(names[0].contains("Windows 11 26H2 专业版 / 企业版"));
        assert_eq!(names[1], "Windows 11 25H2 专业版 / 企业版（简体中文 x64）");
        assert!(names[2].contains("Windows 11 24H2 专业版 / 企业版"));
        assert!(names[3].contains("Windows 10 22H2 专业版 / 企业版"));
        assert!(names
            .iter()
            .any(|n| n.contains("Windows 10 企业版 LTSC 2021")));
        assert!(names.iter().any(|n| n.contains("Windows 7 SP1 专业版")));
        assert!(!names.iter().any(|n| n.contains("消费者")
            || n.contains("Server")
            || n.contains("工作站")
            || n.contains("English")));
        // 确认 24H2 没有被消费者版重复列出
        assert_eq!(
            curated
                .iter()
                .filter(|s| s.display_name.contains("24H2"))
                .count(),
            1
        );
    }

    #[test]
    #[ignore = "requires the live LetRecovery v4 catalogue service"]
    fn live_missing_mode_defaults_to_the_api_catalogue() {
        let config = RemoteConfig::load_from_server();
        assert!(config.loaded, "{:?}", config.error);
        assert_eq!(config.system_image_mode, SystemImageMode::Api);
        let systems = ConfigManager::parse_system_list(config.dl_content.as_deref().unwrap());
        assert!(!systems.is_empty());
        assert!(systems.iter().any(|system| system.is_win11));
        assert!(systems.iter().any(|system| !system.is_win11));
    }
}
