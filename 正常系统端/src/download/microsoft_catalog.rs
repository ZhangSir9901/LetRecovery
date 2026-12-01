//! 本文件核心作用：从微软官方 MCT 目录获取并校验简体中文商业版（专业版/企业版）系统镜像直链。
//! Microsoft Media Creation Tool product-catalogue boundary.
//!
//! Fetches official Simplified-Chinese x64/x86 business ESD payloads (`CLIENTBUSINESS_VOL`,
//! containing Professional and Enterprise editions) from:
//! 1. Dynamic Windows 11 Update Metadata Service (26H2 / latest),
//! 2. Windows 11 24H2 official MCT CAB (`LinkId=2156292`), and
//! 3. Windows 10 22H2 official MCT CAB (`LinkId=841361`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use reqwest::blocking::{Client, Response};
use reqwest::header::{ACCEPT, CONTENT_ENCODING, CONTENT_TYPE};
use reqwest::redirect::{Action, Attempt, Policy};
use reqwest::Url;
use serde::Deserialize;

use crate::download::config::OnlineSystem;

const UPDATE_SEARCH_URL: &str =
    "https://fe3.delivery.mp.microsoft.com/UpdateMetadataService/updates/search/v1/bydeviceinfo/";
const WINDOWS_11_PRODUCTS: &str = "PN=Windows.Products.Cab.amd64&V=0.0.0.0";
const WINDOWS_11_DEVICE_ATTRIBUTES: &str = "DUScan=1;OSVersion=10.0.26100.1";
const WINDOWS_11_24H2_PRODUCTS_CAB: &str = "https://go.microsoft.com/fwlink?linkid=2156292";
const WINDOWS_10_PRODUCTS_CAB: &str = "https://go.microsoft.com/fwlink/?LinkId=841361";
const PRODUCTS_XML: &str = "products.xml";
const MAX_REDIRECTS: usize = 5;
const MAX_METADATA_BYTES: usize = 512 * 1024;
const MAX_CAB_BYTES: usize = 1024 * 1024;
const MAX_XML_BYTES: usize = 8 * 1024 * 1024;
const MIN_CAB_BYTES: u64 = 1024;
const MAX_ESD_BYTES: u64 = 16 * 1024 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct UpdateSearchResult {
    #[serde(default)]
    update_ids: Vec<String>,
    #[serde(default)]
    file_locations: Vec<UpdateFileLocation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct UpdateFileLocation {
    file_name: String,
    size: u64,
    #[serde(default)]
    digest: String,
    #[serde(default)]
    content_type: String,
    url: String,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
struct UpdateSearchRequest<'a> {
    products: &'a str,
    device_attributes: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProductImage {
    filename: String,
    download_url: String,
    size: u64,
    sha256: Option<String>,
    is_win11: bool,
    build: u32,
    release: String,
    arch_label: &'static str,
}

/// Fetches the current official Simplified-Chinese business (`CLIENTBUSINESS_VOL`: Pro/Enterprise)
/// ESD catalogue concurrently from Microsoft's live dynamic and official fwlink MCT feeds.
///
/// Each feed runs on its own scoped thread so network latency across the three endpoints does not
/// accumulate serially; fails closed only when every source fails or yields zero business ESD entries.
pub fn fetch_current_systems() -> Result<Vec<OnlineSystem>> {
    let client = build_client()?;
    let (res_dynamic, res_24h2, res_win10) = std::thread::scope(|scope| {
        let h_dynamic = scope.spawn(|| {
            fetch_windows_11_cab_location(&client)
                .context("query Microsoft dynamic Windows 11 products.cab metadata")
                .and_then(|loc| {
                    fetch_and_parse_products_cab(&client, &loc)
                        .context("read Microsoft dynamic Windows 11 products.cab")
                })
        });
        let h_24h2 = scope.spawn(|| {
            fetch_legacy_products_cab(&client, WINDOWS_11_24H2_PRODUCTS_CAB)
                .context("read Microsoft Win11 24H2 products.cab")
        });
        let h_win10 = scope.spawn(|| {
            fetch_legacy_products_cab(&client, WINDOWS_10_PRODUCTS_CAB)
                .context("read Microsoft Win10 22H2 products.cab")
        });
        (
            h_dynamic
                .join()
                .map_err(|_| anyhow::anyhow!("Microsoft dynamic Win11 thread panicked"))
                .and_then(|r| r),
            h_24h2
                .join()
                .map_err(|_| anyhow::anyhow!("Microsoft Win11 24H2 thread panicked"))
                .and_then(|r| r),
            h_win10
                .join()
                .map_err(|_| anyhow::anyhow!("Microsoft Win10 22H2 thread panicked"))
                .and_then(|r| r),
        )
    });

    let mut collected: Vec<ProductImage> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    match res_dynamic {
        Ok(list) => collected.extend(list),
        Err(error) => {
            log::warn!("微软动态 Win11 商业版目录拉取失败: {error:#}");
            errors.push(format!("Win11 dynamic: {error:#}"));
        }
    }
    for (label, res) in [("Win11 24H2", res_24h2), ("Win10 22H2", res_win10)] {
        match res {
            Ok(list) => collected.extend(list),
            Err(error) => {
                log::warn!("微软 {label} 官方商业版目录拉取失败: {error:#}");
                errors.push(format!("{label}: {error:#}"));
            }
        }
    }

    let mut seen_urls = std::collections::BTreeSet::new();
    let mut systems = Vec::new();
    for image in collected {
        let key = image
            .download_url
            .split(['?', '#'])
            .next()
            .unwrap_or(&image.download_url)
            .to_ascii_lowercase();
        if seen_urls.insert(key) {
            systems.push(to_online_system(image));
        }
    }

    if systems.is_empty() {
        bail!(
            "all Microsoft MCT business feeds failed: {}",
            errors.join("; ")
        );
    }
    Ok(systems)
}

fn build_client() -> Result<Client> {
    Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent("LetRecovery/official-microsoft-catalogue")
        .redirect(Policy::custom(official_redirect_policy))
        .build()
        .context("create Microsoft catalogue HTTP client")
}

fn official_redirect_policy(attempt: Attempt<'_>) -> Action {
    if attempt.previous().len() >= MAX_REDIRECTS {
        return attempt.error("too many Microsoft catalogue redirects");
    }
    if is_allowed_transport_url(attempt.url()) {
        attempt.follow()
    } else {
        attempt.error("Microsoft catalogue redirected outside an allowed host")
    }
}

fn fetch_windows_11_cab_location(client: &Client) -> Result<UpdateFileLocation> {
    let response = client
        .post(UPDATE_SEARCH_URL)
        .header(ACCEPT, "application/json")
        .json(&UpdateSearchRequest {
            products: WINDOWS_11_PRODUCTS,
            device_attributes: WINDOWS_11_DEVICE_ATTRIBUTES,
        })
        .send()
        .context("send Microsoft Update Metadata Service request")?;
    validate_final_url(&response, TransportRole::Metadata)?;
    let text = read_bounded(response, MAX_METADATA_BYTES)
        .context("read Microsoft Update Metadata Service response")?;
    let results: Vec<UpdateSearchResult> =
        serde_json::from_slice(&text).context("parse Microsoft update metadata JSON")?;

    let mut locations = Vec::new();
    for result in results {
        if result.update_ids.len() != 1 || !is_uuid(&result.update_ids[0]) {
            bail!("Microsoft update metadata returned an invalid update identity");
        }
        locations.extend(
            result
                .file_locations
                .into_iter()
                .filter(|location| location.file_name.eq_ignore_ascii_case("products.cab")),
        );
    }
    match locations.len() {
        1 => validate_dynamic_cab_location(locations.remove(0)),
        0 => bail!("Microsoft update metadata did not return products.cab"),
        _ => bail!("Microsoft update metadata returned multiple products.cab files"),
    }
}

fn validate_dynamic_cab_location(location: UpdateFileLocation) -> Result<UpdateFileLocation> {
    if !(MIN_CAB_BYTES..=MAX_CAB_BYTES as u64).contains(&location.size) {
        bail!("Microsoft products.cab declared an unsafe size");
    }
    if !location.content_type.eq_ignore_ascii_case("Metadata") {
        bail!("Microsoft products.cab has an unexpected content type");
    }
    let digest = BASE64_STANDARD
        .decode(location.digest.trim())
        .context("decode Microsoft products.cab SHA-256 digest")?;
    if digest.len() != 32 {
        bail!("Microsoft products.cab digest is not SHA-256");
    }
    let url = Url::parse(&location.url).context("parse Microsoft products.cab URL")?;
    if !is_dynamic_cab_url(&url) {
        bail!("Microsoft products.cab URL is outside the delivery service");
    }
    Ok(location)
}

fn fetch_and_parse_products_cab(
    client: &Client,
    location: &UpdateFileLocation,
) -> Result<Vec<ProductImage>> {
    let response = client
        .get(&location.url)
        .header(
            ACCEPT,
            "application/vnd.ms-cab-compressed, application/octet-stream",
        )
        .header("Accept-Encoding", "identity")
        .send()
        .context("download Microsoft products.cab")?;
    validate_final_url(&response, TransportRole::Cabinet)?;
    let bytes = read_bounded(response, MAX_CAB_BYTES)?;
    if bytes.len() as u64 != location.size {
        bail!(
            "Microsoft products.cab size mismatch: expected {}, got {}",
            location.size,
            bytes.len()
        );
    }
    verify_cab_digest(&bytes, &location.digest)?;
    parse_cab_bytes(&bytes, ImageHashPolicy::RequireSha256)
}

fn fetch_legacy_products_cab(client: &Client, cab_url: &str) -> Result<Vec<ProductImage>> {
    let response = client
        .get(cab_url)
        .header(
            ACCEPT,
            "application/vnd.ms-cab-compressed, application/octet-stream",
        )
        .header("Accept-Encoding", "identity")
        .send()
        .context("download Microsoft legacy products.cab")?;
    validate_final_url(&response, TransportRole::LegacyCabinet)?;
    let bytes = read_bounded(response, MAX_CAB_BYTES)?;
    if bytes.len() < MIN_CAB_BYTES as usize {
        bail!("Microsoft legacy products.cab is unexpectedly small");
    }
    parse_cab_bytes(&bytes, ImageHashPolicy::AllowLegacySha1)
}

fn verify_cab_digest(bytes: &[u8], expected_base64: &str) -> Result<()> {
    let expected = BASE64_STANDARD
        .decode(expected_base64.trim())
        .context("decode Microsoft products.cab digest")?;
    let actual_hex = lr_core::hash::sha256_bytes(bytes);
    let actual = hex_to_bytes(&actual_hex)?;
    if actual != expected {
        bail!("Microsoft products.cab SHA-256 mismatch");
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ImageHashPolicy {
    RequireSha256,
    AllowLegacySha1,
}

fn parse_cab_bytes(bytes: &[u8], hash_policy: ImageHashPolicy) -> Result<Vec<ProductImage>> {
    if bytes.len() < MIN_CAB_BYTES as usize
        || bytes.len() > MAX_CAB_BYTES
        || !bytes.starts_with(b"MSCF")
    {
        bail!("Microsoft products.cab is not a bounded CAB file");
    }
    let temp = lr_core::scoped_temp_file::ScopedTempDir::create_in(
        &std::env::temp_dir(),
        "letrecovery-microsoft-products",
    )
    .context("create products.cab temporary directory")?;
    let cab_path = temp.path().join("products.cab");
    let mut cab = File::create(&cab_path).context("create temporary products.cab")?;
    cab.write_all(bytes)
        .context("write temporary products.cab")?;
    cab.flush().context("flush temporary products.cab")?;
    drop(cab);

    let extractor = lr_core::windows_cabinet::CabinetExtractor::new()?;
    let entries = extractor
        .list_contents(&cab_path)
        .context("enumerate Microsoft products.cab")?;
    if entries.len() != 1 || !entries[0].eq_ignore_ascii_case(PRODUCTS_XML) {
        bail!("Microsoft products.cab must contain only products.xml");
    }
    let output = temp.path().join("expanded");
    let files = extractor
        .extract(&cab_path, &output)
        .context("extract Microsoft products.xml with SetupAPI")?;
    if files.len() != 1 {
        bail!("Microsoft products.cab extraction returned an unexpected file count");
    }
    let xml_path = &files[0];
    if !xml_path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(PRODUCTS_XML))
    {
        bail!("Microsoft products.cab extracted an unexpected file");
    }
    let mut xml = Vec::new();
    File::open(xml_path)
        .context("open extracted Microsoft products.xml")?
        .take(MAX_XML_BYTES as u64 + 1)
        .read_to_end(&mut xml)
        .context("read extracted Microsoft products.xml")?;
    if xml.len() > MAX_XML_BYTES {
        bail!("Microsoft products.xml exceeds the bounded size limit");
    }
    let xml = std::str::from_utf8(&xml).context("Microsoft products.xml is not UTF-8")?;
    parse_products_xml(xml, hash_policy)
}

fn parse_products_xml(xml: &str, hash_policy: ImageHashPolicy) -> Result<Vec<ProductImage>> {
    let document = roxmltree::Document::parse(xml).context("parse Microsoft products.xml")?;
    if document.root_element().tag_name().name() != "MCT" {
        bail!("Microsoft products.xml has an unexpected root element");
    }
    let mut images = BTreeMap::<String, ProductImage>::new();
    for node in document
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "File")
    {
        let filename = child_text(node, "FileName").unwrap_or_default();
        let language = child_text(node, "LanguageCode").unwrap_or_default();
        let architecture = child_text(node, "Architecture").unwrap_or_default();
        if !language.eq_ignore_ascii_case("zh-cn") {
            continue;
        }
        let Some(arch_label) = classify_business_zh_cn_arch(filename, architecture) else {
            continue;
        };

        let url_text = child_text(node, "FilePath").context("business ESD has no FilePath")?;
        let url = validate_esd_url(url_text)?;
        let size = child_text(node, "Size")
            .context("business ESD has no Size")?
            .parse::<u64>()
            .context("business ESD has an invalid Size")?;
        if size == 0 || size > MAX_ESD_BYTES {
            bail!("business ESD declared an unsafe size");
        }
        let sha256 = match child_text(node, "Sha256") {
            Some(value) => {
                let value = value.trim().to_ascii_lowercase();
                if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    bail!("business ESD has an invalid SHA-256");
                }
                Some(value)
            }
            None if matches!(hash_policy, ImageHashPolicy::RequireSha256) => {
                bail!("business ESD has no SHA-256");
            }
            None => {
                let sha1 = child_text(node, "Sha1")
                    .context("legacy business ESD has no declared hash")?
                    .trim();
                if sha1.len() != 40 || !sha1.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    bail!("legacy business ESD has an invalid SHA-1");
                }
                None
            }
        };
        lr_core::download_integrity::validate_download_filename(filename)
            .context("business ESD has an unsafe filename")?;
        if url
            .path_segments()
            .and_then(Iterator::last)
            .is_none_or(|remote_name| remote_name != filename)
        {
            bail!("business ESD filename does not match its Microsoft URL");
        }
        let (is_win11, build, release) = classify_release(filename)?;
        let image = ProductImage {
            filename: filename.to_owned(),
            download_url: url.to_string(),
            size,
            sha256,
            is_win11,
            build,
            release,
            arch_label,
        };
        let identity = image.download_url.to_ascii_lowercase();
        if let Some(existing) = images.get(&identity) {
            if existing != &image {
                bail!("Microsoft products.xml contains conflicting duplicate ESD metadata");
            }
        } else {
            images.insert(identity, image);
        }
    }
    if images.is_empty() {
        bail!("Microsoft products.xml has no Simplified-Chinese x64/x86 business ESD");
    }
    let mut sorted: Vec<ProductImage> = images.into_values().collect();
    sorted.sort_by(|a, b| {
        b.is_win11
            .cmp(&a.is_win11)
            .then_with(|| b.build.cmp(&a.build))
            .then_with(|| (b.arch_label == "x64").cmp(&(a.arch_label == "x64")))
    });
    Ok(sorted)
}

fn child_text<'a, 'input>(node: roxmltree::Node<'a, 'input>, name: &str) -> Option<&'a str> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
        .and_then(|child| child.text())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn classify_business_zh_cn_arch(filename: &str, architecture: &str) -> Option<&'static str> {
    let lower = filename.to_ascii_lowercase();
    if architecture.eq_ignore_ascii_case("x64")
        && lower.ends_with("_clientbusiness_vol_x64fre_zh-cn.esd")
    {
        Some("x64")
    } else if architecture.eq_ignore_ascii_case("x86")
        && lower.ends_with("_clientbusiness_vol_x86fre_zh-cn.esd")
    {
        Some("x86")
    } else {
        None
    }
}

fn classify_release(filename: &str) -> Result<(bool, u32, String)> {
    let build = filename
        .split('.')
        .next()
        .context("business ESD filename has no build")?
        .parse::<u32>()
        .context("business ESD filename has an invalid build")?;
    let is_win11 = match build {
        10_240..=21_999 => false,
        22_000..=99_999 => true,
        _ => bail!("business ESD build is outside the supported Windows 10/11 range"),
    };
    let release = filename
        .split(|character: char| !character.is_ascii_alphanumeric())
        .find(|part| {
            let lower = part.to_ascii_lowercase();
            lower.len() == 4
                && lower.as_bytes()[0].is_ascii_digit()
                && lower.as_bytes()[1].is_ascii_digit()
                && lower.as_bytes()[2] == b'h'
                && matches!(lower.as_bytes()[3], b'1' | b'2')
        })
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| match build {
            26_300..=26_399 => "26H2".to_owned(),
            26_200..=26_299 => "25H2".to_owned(),
            26_100..=26_199 => "24H2".to_owned(),
            22_631..=22_699 => "23H2".to_owned(),
            22_621..=22_630 => "22H2".to_owned(),
            22_000..=22_620 => "21H2".to_owned(),
            19_045 => "22H2".to_owned(),
            19_044 => "21H2".to_owned(),
            19_043 => "21H1".to_owned(),
            19_042 => "20H2".to_owned(),
            19_041 => "2004".to_owned(),
            18_363 => "1909".to_owned(),
            18_362 => "1903".to_owned(),
            17_763 => "1809".to_owned(),
            17_134 => "1803".to_owned(),
            16_299 => "1709".to_owned(),
            _ => format!("Build {build}"),
        });
    Ok((is_win11, build, release))
}

fn validate_esd_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("parse Microsoft consumer ESD URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str() != Some("dl.delivery.mp.microsoft.com")
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().to_ascii_lowercase().ends_with(".esd")
    {
        bail!("consumer ESD URL is outside the long-lived Microsoft delivery boundary");
    }
    Ok(url)
}

fn to_online_system(image: ProductImage) -> OnlineSystem {
    let family = if image.is_win11 {
        "Windows 11"
    } else {
        "Windows 10"
    };
    OnlineSystem {
        download_url: image.download_url,
        display_name: format!(
            "{family} {} 专业版 / 企业版（简体中文 {}，{}）",
            image.release,
            image.arch_label,
            format_bytes(image.size)
        ),
        is_win11: image.is_win11,
        filename: Some(image.filename),
        md5: None,
        sha256: image.sha256,
    }
}

fn format_bytes(bytes: u64) -> String {
    format!("{:.2} GB", bytes as f64 / 1024_f64.powi(3))
}

fn read_bounded(response: Response, limit: usize) -> Result<Vec<u8>> {
    if response
        .headers()
        .get(CONTENT_ENCODING)
        .is_some_and(|value| {
            !value
                .to_str()
                .is_ok_and(|value| value.eq_ignore_ascii_case("identity"))
        })
    {
        bail!("Microsoft catalogue response used content encoding");
    }
    let response = response
        .error_for_status()
        .context("Microsoft catalogue returned an HTTP error")?;
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        bail!("Microsoft catalogue response exceeds the bounded size limit");
    }
    let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
    response
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read Microsoft catalogue response")?;
    if bytes.len() > limit {
        bail!("Microsoft catalogue response exceeds the bounded size limit");
    }
    Ok(bytes)
}

#[derive(Clone, Copy)]
enum TransportRole {
    Metadata,
    Cabinet,
    LegacyCabinet,
}

fn validate_final_url(response: &Response, role: TransportRole) -> Result<()> {
    let valid = match role {
        TransportRole::Metadata => {
            response.url().scheme() == "https" && response.url().as_str() == UPDATE_SEARCH_URL
        }
        TransportRole::Cabinet => is_cabinet_download_url(response.url()),
        TransportRole::LegacyCabinet => {
            response.url().scheme() == "https"
                && response.url().host_str().is_some_and(|host| {
                    host == "download.microsoft.com" || host.ends_with(".download.microsoft.com")
                })
        }
    };
    if !valid {
        bail!("Microsoft catalogue response used an unexpected final URL");
    }
    if matches!(role, TransportRole::Metadata)
        && !response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().starts_with("application/json"))
    {
        bail!("Microsoft metadata response is not JSON");
    }
    Ok(())
}

fn is_allowed_transport_url(url: &Url) -> bool {
    (url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some("go.microsoft.com")
                | Some("download.microsoft.com")
                | Some("fe3.delivery.mp.microsoft.com")
        ))
        || is_cabinet_download_url(url)
}

fn is_dynamic_cab_url(url: &Url) -> bool {
    is_cabinet_download_url(url) && url.host_str() == Some("tlu.dl.delivery.mp.microsoft.com")
}

fn is_cabinet_download_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && matches!(
            url.host_str(),
            Some("tlu.dl.delivery.mp.microsoft.com") | Some("dl.delivery.mp.microsoft.com")
        )
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn hex_to_bytes(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid hexadecimal digest");
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hexadecimal bytes are ASCII");
            u8::from_str_radix(text, 16).context("decode hexadecimal digest")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CURRENT_26H2_XML: &str = r#"
      <MCT><Catalogs><Catalog><PublishedMedia><Files>
        <File>
          <FileName>26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTCONSUMER_RET_x64FRE_zh-cn.esd</FileName>
          <LanguageCode>zh-cn</LanguageCode><Architecture>x64</Architecture>
          <Edition>Professional</Edition><Size>6167539878</Size>
          <Sha256>9af007141812ab958a957d12378e79c29da712ed979697e182548dcdb5cb3d78</Sha256>
          <FilePath>http://dl.delivery.mp.microsoft.com/filestreamingservice/files/06947912-0f3c-4098-b6d3-05f51d27373a/26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTCONSUMER_RET_x64FRE_zh-cn.esd</FilePath>
        </File>
        <File>
          <FileName>26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTCHINA_RET_x64FRE_zh-cn.esd</FileName>
          <LanguageCode>zh-cn</LanguageCode><Architecture>x64</Architecture>
          <Edition>CoreCountrySpecific</Edition><Size>6100000000</Size>
          <Sha256>9af007141812ab958a957d12378e79c29da712ed979697e182548dcdb5cb3d78</Sha256>
          <FilePath>http://dl.delivery.mp.microsoft.com/filestreamingservice/files/11111111-0f3c-4098-b6d3-05f51d27373a/26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTCHINA_RET_x64FRE_zh-cn.esd</FilePath>
        </File>
        <File>
          <FileName>26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd</FileName>
          <LanguageCode>zh-cn</LanguageCode><Architecture>x64</Architecture>
          <Edition>Enterprise</Edition><Size>5981234567</Size>
          <Sha256>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</Sha256>
          <FilePath>http://dl.delivery.mp.microsoft.com/filestreamingservice/files/22222222-0f3c-4098-b6d3-05f51d27373a/26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd</FilePath>
        </File>
        <File>
          <FileName>26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTBUSINESS_VOL_A64FRE_zh-cn.esd</FileName>
          <LanguageCode>zh-cn</LanguageCode><Architecture>ARM64</Architecture>
          <Edition>Enterprise</Edition><Size>5800000000</Size>
          <Sha256>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</Sha256>
          <FilePath>http://dl.delivery.mp.microsoft.com/filestreamingservice/files/33333333-0f3c-4098-b6d3-05f51d27373a/26300.9974.261109-1159.26h2_ge_release_svc_refresh_CLIENTBUSINESS_VOL_A64FRE_zh-cn.esd</FilePath>
        </File>
      </Files></PublishedMedia></Catalog></Catalogs></MCT>
    "#;

    const LEGACY_24H2_AND_22H2_XML: &str = r#"
      <MCT><Catalogs><Catalog><PublishedMedia><Files>
        <File>
          <FileName>26100.4349.250607-1500.ge_release_svc_refresh_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd</FileName>
          <LanguageCode>zh-cn</LanguageCode><Architecture>x64</Architecture>
          <Edition>Enterprise</Edition><Size>5900000000</Size>
          <Sha1>1f100bb1a02e66e04401dbea6de91687160adb35</Sha1>
          <FilePath>http://dl.delivery.mp.microsoft.com/filestreamingservice/files/471ba147-8ecc-4062-b858-1ce5b706b822/26100.4349.250607-1500.ge_release_svc_refresh_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd</FilePath>
        </File>
        <File>
          <FileName>19045.3803.231204-0204.22h2_release_svc_refresh_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd</FileName>
          <LanguageCode>zh-cn</LanguageCode><Architecture>x64</Architecture>
          <Edition>Enterprise</Edition><Size>4050000000</Size>
          <Sha1>b4c440e96bd81efc6245d5fcc4682440d738e51a</Sha1>
          <FilePath>http://dl.delivery.mp.microsoft.com/filestreamingservice/files/04dcfb20-5583-43e7-8be1-30501b0a1c6e/19045.3803.231204-0204.22h2_release_svc_refresh_CLIENTBUSINESS_VOL_x64FRE_zh-cn.esd</FilePath>
        </File>
        <File>
          <FileName>19045.3803.231204-0204.22h2_release_svc_refresh_CLIENTBUSINESS_VOL_x86FRE_zh-cn.esd</FileName>
          <LanguageCode>zh-cn</LanguageCode><Architecture>x86</Architecture>
          <Edition>Enterprise</Edition><Size>2950000000</Size>
          <Sha1>96b6fc82869976f72adb1d9e5933bcf36eddc15e</Sha1>
          <FilePath>http://dl.delivery.mp.microsoft.com/filestreamingservice/files/2c06324f-4fb7-4454-92ad-7787d59851dd/19045.3803.231204-0204.22h2_release_svc_refresh_CLIENTBUSINESS_VOL_x86FRE_zh-cn.esd</FilePath>
        </File>
      </Files></PublishedMedia></Catalog></Catalogs></MCT>
    "#;

    #[test]
    fn parses_only_zh_cn_business_esds_and_excludes_consumer_and_arm64() {
        let images = parse_products_xml(CURRENT_26H2_XML, ImageHashPolicy::RequireSha256).unwrap();
        assert_eq!(images.len(), 1);
        let image = &images[0];
        assert!(image.is_win11);
        assert_eq!(image.release, "26H2");
        assert_eq!(image.arch_label, "x64");
        assert_eq!(image.size, 5_981_234_567);
        assert_eq!(image.sha256.as_deref().map(str::len), Some(64));
        assert!(image.download_url.contains("CLIENTBUSINESS_VOL"));
    }

    #[test]
    fn classifies_24h2_build_without_token_and_win10_x64_x86_business_esds() {
        let images =
            parse_products_xml(LEGACY_24H2_AND_22H2_XML, ImageHashPolicy::AllowLegacySha1).unwrap();
        assert_eq!(images.len(), 3);
        assert!(images[0].is_win11);
        assert_eq!(images[0].release, "24H2");
        assert_eq!(images[0].arch_label, "x64");
        assert!(!images[1].is_win11);
        assert_eq!(images[1].release, "22H2");
        assert_eq!(images[1].arch_label, "x64");
        assert!(!images[2].is_win11);
        assert_eq!(images[2].arch_label, "x86");
        assert!(
            parse_products_xml(LEGACY_24H2_AND_22H2_XML, ImageHashPolicy::RequireSha256).is_err()
        );
    }

    #[test]
    fn rejects_non_delivery_and_signed_query_esd_urls() {
        assert!(validate_esd_url("https://example.com/windows.esd").is_err());
        assert!(validate_esd_url(
            "http://dl.delivery.mp.microsoft.com/files/windows.esd?temporary=true"
        )
        .is_err());
    }

    #[test]
    fn update_metadata_requires_one_products_cab_and_sha256() {
        let valid = UpdateFileLocation {
            file_name: "products.cab".into(),
            size: 43_917,
            digest: "LmOE+TgNCX7leapHdQRWa+F/EYrIBvx7NS6D4O+SFJw=".into(),
            content_type: "Metadata".into(),
            url: "http://tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/id?P1=1"
                .into(),
        };
        assert!(validate_dynamic_cab_location(valid).is_ok());
    }

    #[test]
    fn transport_allowlist_rejects_lookalike_hosts() {
        assert!(is_dynamic_cab_url(
            &Url::parse("http://tlu.dl.delivery.mp.microsoft.com/files/id?P1=1").unwrap()
        ));
        assert!(!is_dynamic_cab_url(
            &Url::parse("http://tlu.dl.delivery.mp.microsoft.com.example/files/id").unwrap()
        ));
    }

    #[test]
    fn formats_official_list_entry_with_pro_enterprise_zh_cn_label() {
        let mut images =
            parse_products_xml(CURRENT_26H2_XML, ImageHashPolicy::RequireSha256).unwrap();
        let system = to_online_system(images.remove(0));
        assert!(system
            .display_name
            .starts_with("Windows 11 26H2 专业版 / 企业版"));
        assert!(system.display_name.contains("简体中文 x64"));
        assert_eq!(system.sha256.as_deref().map(str::len), Some(64));
    }

    #[test]
    #[ignore = "requires the live Microsoft Update Metadata Service"]
    fn live_catalogue_returns_zh_cn_business_esds() {
        let systems = fetch_current_systems().unwrap();
        assert!(systems
            .iter()
            .any(|system| system.is_win11 && system.download_url.contains("CLIENTBUSINESS_VOL")));
        assert!(systems
            .iter()
            .any(|system| !system.is_win11 && system.download_url.contains("CLIENTBUSINESS_VOL")));
        assert!(systems
            .iter()
            .all(|system| !system.download_url.contains("CLIENTCONSUMER_RET")));
    }
}
