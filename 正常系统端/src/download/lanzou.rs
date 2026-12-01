//! 本文件核心作用：蓝奏云分享链接解析、多域名容灾自愈及通用软件链接后台探活引擎（仅执行标准HTTP流程，不绕过任何反爬人机校验）。

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use reqwest::blocking::Client;
use reqwest::header::{
    ACCEPT_LANGUAGE, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN,
    RANGE, REFERER, SET_COOKIE, USER_AGENT,
};
use reqwest::redirect::Policy;
use reqwest::Url;

use lr_core::download_integrity::validate_download_filename;
use lr_core::lanzou_parser::{
    candidate_lanzou_urls, classify_lanzou_share_html, detect_antibot_challenge,
    extract_ajaxm_request, extract_file_page_metadata, extract_folder_ajax_request,
    extract_iframe_path, is_lanzou_folder_url, is_lanzou_url, is_lanzou_url_with_custom,
    parse_ajaxm_response, parse_folder_response, sanitize_resolved_filename, url_origin,
    LanzouFolderItem, LanzouParseError, SharePageVerdict,
};

static PREFERRED_LANZOU_HOST: Mutex<Option<String>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SoftwareLinkHealth {
    #[default]
    Checking,
    Valid,
    Warning,
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoftwareLinkProbeOutcome {
    pub health: SoftwareLinkHealth,
    pub effective_url: String,
    pub detail: String,
}

const BROWSER_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedLanzouDownload {
    pub final_url: String,
    pub filename: String,
    pub file_size: Option<String>,
    pub headers: Vec<String>,
}

/// 生成供 aria2 / 下载器使用的蓝奏云标准请求头。
pub fn lanzou_download_headers(share_url: &str) -> Vec<String> {
    vec![
        format!("User-Agent: {BROWSER_USER_AGENT}"),
        "Accept-Language: zh-CN,zh;q=0.9,en;q=0.8".to_owned(),
        format!("Referer: {share_url}"),
    ]
}

fn build_http_client() -> Result<Client> {
    Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(12))
        .timeout(Duration::from_secs(25))
        .user_agent(BROWSER_USER_AGENT)
        .build()
        .context("创建蓝奏云 HTTP 客户端失败")
}

fn collect_cookies(jar: &mut BTreeMap<String, String>, headers: &reqwest::header::HeaderMap) {
    for value in headers.get_all(SET_COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        if let Some(pair) = raw.split(';').next() {
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if !key.is_empty() && !val.eq_ignore_ascii_case("deleted") {
                    jar.insert(key.to_owned(), val.to_owned());
                }
            }
        }
    }
}

fn cookie_header_value(jar: &BTreeMap<String, String>) -> Option<String> {
    if jar.is_empty() {
        return None;
    }
    Some(
        jar.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn join_url(base: &str, relative_or_abs: &str) -> Result<String> {
    if relative_or_abs.starts_with("http://") || relative_or_abs.starts_with("https://") {
        return Ok(relative_or_abs.to_owned());
    }
    let parsed_base = Url::parse(base).context("解析基础 URL 失败")?;
    Ok(parsed_base
        .join(relative_or_abs)
        .context("拼接相对路径失败")?
        .into())
}

fn get_following_same_session(
    client: &Client,
    url: &str,
    referer: Option<&str>,
    jar: &mut BTreeMap<String, String>,
) -> Result<(String, reqwest::header::HeaderMap, String)> {
    let mut current = url.to_owned();
    for _ in 0..5 {
        let mut req = client
            .get(&current)
            .header(ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9,en;q=0.8");
        if let Some(ref_url) = referer {
            req = req.header(REFERER, ref_url);
        }
        if let Some(cookie) = cookie_header_value(jar) {
            req = req.header(COOKIE, cookie);
        }
        let resp = req.send().with_context(|| format!("请求 {current} 失败"))?;
        collect_cookies(jar, resp.headers());
        if resp.status().is_redirection() {
            if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                current = join_url(&current, loc)?;
                continue;
            }
        }
        if !resp.status().is_success() {
            bail!("蓝奏云页面返回状态码 {}", resp.status());
        }
        let headers = resp.headers().clone();
        let body = resp.text().context("读取蓝奏云页面内容失败")?;
        return Ok((current, headers, body));
    }
    bail!("蓝奏云页面重定向次数过多")
}

fn read_preferred_lanzou_host() -> Option<String> {
    PREFERRED_LANZOU_HOST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn remember_preferred_lanzou_host(url: &str) {
    if let Ok(parsed) = Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            let mut slot = PREFERRED_LANZOU_HOST
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *slot = Some(host.to_ascii_lowercase());
        }
    }
}

fn fetch_with_host_fallback(
    client: &Client,
    share_url: &str,
    jar: &mut BTreeMap<String, String>,
) -> Result<(String, String)> {
    let preferred = read_preferred_lanzou_host();
    let candidates = candidate_lanzou_urls(share_url, &[], preferred.as_deref());
    let mut last_err: Option<anyhow::Error> = None;

    for (attempt, candidate) in candidates.into_iter().take(6).enumerate() {
        jar.clear();
        match get_following_same_session(client, &candidate, None, jar) {
            Ok((effective_url, _, html)) => match classify_lanzou_share_html(&html) {
                SharePageVerdict::DeadShare(reason) => {
                    bail!("蓝奏云分享已失效或被取消（{reason}）");
                }
                SharePageVerdict::ValidShare => {
                    remember_preferred_lanzou_host(&effective_url);
                    if attempt > 0 {
                        log::info!("[LANZOU] 原域名不可达，已自动切换可用域名 {effective_url}");
                    }
                    return Ok((effective_url, html));
                }
                SharePageVerdict::AntiBotChallenge => {
                    return Ok((effective_url, html));
                }
                SharePageVerdict::UnrecognizedPage => {
                    last_err = Some(anyhow::anyhow!("域名 {effective_url} 未返回有效蓝奏页面"));
                }
            },
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("所有蓝奏云镜像域名均无法连接")))
}

fn decode_response_body_bytes(raw: &[u8], is_gzip_header: bool, max_decoded: usize) -> String {
    if is_gzip_header || raw.starts_with(&[0x1f, 0x8b]) {
        let mut decoded = Vec::with_capacity(raw.len().saturating_mul(2));
        let mut decoder = GzDecoder::new(raw).take(max_decoded as u64);
        let _ = decoder.read_to_end(&mut decoded);
        if !decoded.is_empty() {
            return String::from_utf8_lossy(&decoded).into_owned();
        }
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn read_response_text_bounded(
    resp: reqwest::blocking::Response,
    max_bytes: usize,
) -> std::io::Result<String> {
    let is_gzip_header = resp
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.to_ascii_lowercase().contains("gzip"));
    let mut raw = Vec::with_capacity(max_bytes.min(32 * 1024));
    let _ = resp.take(max_bytes as u64).read_to_end(&mut raw)?;
    Ok(decode_response_body_bytes(
        &raw,
        is_gzip_header,
        max_bytes.saturating_mul(4),
    ))
}

fn should_send_range_probe(raw_url: &str) -> bool {
    let path_part = raw_url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    [
        ".exe", ".msi", ".zip", ".7z", ".rar", ".iso", ".wim", ".esd", ".gho", ".apk", ".dmg",
    ]
    .iter()
    .any(|ext| path_part.ends_with(ext))
}

fn contains_dead_share_phrase(text: &str) -> Option<&'static str> {
    [
        "分享的文件已经被取消",
        "文件取消分享了",
        "该分享已失效",
        "此链接分享内容可能因为涉及侵权",
        "啊哦，你来晚了",
        "文件不存在",
        "分享已取消",
    ]
    .into_iter()
    .find(|phrase| text.contains(phrase))
}

/// 探测任意软件或自定义系统网页链接有效性：
/// - 蓝奏云与伪装域名链接会自动尝试原域名、上次成功域名、管理员新增备用域名及内置活跃镜像域名；
/// - 正确解压 `gzip` 压缩 HTML，并识别蓝奏文件夹准入页，避免误报红灯；
/// - 非蓝奏云网页使用标准 GET（仅二进制直链后缀附带 Range），偶发超时自动重试一次。
pub fn probe_software_link(
    raw_url: &str,
    _extraction_code: &str,
    custom_lanzou_domains: &[String],
) -> SoftwareLinkProbeOutcome {
    let trimmed = raw_url.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return SoftwareLinkProbeOutcome {
            health: SoftwareLinkHealth::Invalid,
            effective_url: trimmed.to_owned(),
            detail: "链接格式无效".to_owned(),
        };
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return SoftwareLinkProbeOutcome {
            health: SoftwareLinkHealth::Invalid,
            effective_url: trimmed.to_owned(),
            detail: "仅支持 http/https 链接".to_owned(),
        };
    }

    if is_lanzou_url_with_custom(trimmed, custom_lanzou_domains) {
        let Ok(client) = Client::builder()
            .redirect(Policy::limited(6))
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .user_agent(BROWSER_USER_AGENT)
            .build()
        else {
            return SoftwareLinkProbeOutcome {
                health: SoftwareLinkHealth::Invalid,
                effective_url: trimmed.to_owned(),
                detail: "探活客户端初始化失败".to_owned(),
            };
        };

        let orig_host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        let preferred = read_preferred_lanzou_host();
        let candidates =
            candidate_lanzou_urls(trimmed, custom_lanzou_domains, preferred.as_deref());
        let mut saw_warning: Option<String> = None;

        for (attempt, candidate) in candidates.into_iter().take(10).enumerate() {
            let Ok(resp) = client
                .get(&candidate)
                .header(ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9,en;q=0.8")
                .send()
            else {
                continue;
            };
            let status = resp.status();
            let final_url = resp.url().to_string();
            if matches!(status.as_u16(), 401 | 403 | 429 | 503) {
                saw_warning.get_or_insert(final_url);
                continue;
            }
            if !status.is_success() {
                continue;
            }
            let Ok(html) = read_response_text_bounded(resp, 64 * 1024) else {
                continue;
            };
            match classify_lanzou_share_html(&html) {
                SharePageVerdict::DeadShare(reason) => {
                    return SoftwareLinkProbeOutcome {
                        health: SoftwareLinkHealth::Invalid,
                        effective_url: final_url,
                        detail: format!("分享已失效（{reason}）"),
                    };
                }
                SharePageVerdict::ValidShare => {
                    if is_lanzou_url(&final_url) {
                        remember_preferred_lanzou_host(&final_url);
                    }
                    let final_host = Url::parse(&final_url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                        .unwrap_or_default();
                    let (effective_url, detail) = if attempt == 0 {
                        (trimmed.to_owned(), "链接有效".to_owned())
                    } else {
                        let label = if !final_host.is_empty() && final_host != orig_host {
                            format!("有效（已切换 {final_host}）")
                        } else {
                            "链接有效".to_owned()
                        };
                        (final_url, label)
                    };
                    return SoftwareLinkProbeOutcome {
                        health: SoftwareLinkHealth::Valid,
                        effective_url,
                        detail,
                    };
                }
                SharePageVerdict::AntiBotChallenge => {
                    saw_warning.get_or_insert(final_url);
                }
                SharePageVerdict::UnrecognizedPage => {}
            }
        }

        if let Some(url) = saw_warning {
            return SoftwareLinkProbeOutcome {
                health: SoftwareLinkHealth::Warning,
                effective_url: url,
                detail: "源站需浏览器验证，点击可直接打开".to_owned(),
            };
        }

        return SoftwareLinkProbeOutcome {
            health: SoftwareLinkHealth::Invalid,
            effective_url: trimmed.to_owned(),
            detail: "所有蓝奏镜像域名均不可达".to_owned(),
        };
    }

    let Ok(client) = Client::builder()
        .redirect(Policy::limited(6))
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .user_agent(BROWSER_USER_AGENT)
        .build()
    else {
        return SoftwareLinkProbeOutcome {
            health: SoftwareLinkHealth::Invalid,
            effective_url: trimmed.to_owned(),
            detail: "探活客户端初始化失败".to_owned(),
        };
    };

    let use_range = should_send_range_probe(trimmed);
    let mut last_result = SoftwareLinkProbeOutcome {
        health: SoftwareLinkHealth::Invalid,
        effective_url: trimmed.to_owned(),
        detail: "连接超时或无法访问".to_owned(),
    };

    for _attempt in 0..2 {
        let mut req = client
            .get(trimmed)
            .header(ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9,en;q=0.8");
        if use_range {
            req = req.header(RANGE, "bytes=0-16383");
        }
        match req.send() {
            Ok(resp) => {
                let status = resp.status();
                let final_url = resp.url().to_string();
                if status.is_success() {
                    let is_html = resp
                        .headers()
                        .get(CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"));
                    if is_html {
                        if let Ok(snippet) = read_response_text_bounded(resp, 32 * 1024) {
                            if is_lanzou_url(&final_url) {
                                match classify_lanzou_share_html(&snippet) {
                                    SharePageVerdict::DeadShare(reason) => {
                                        return SoftwareLinkProbeOutcome {
                                            health: SoftwareLinkHealth::Invalid,
                                            effective_url: final_url,
                                            detail: format!("分享已失效（{reason}）"),
                                        };
                                    }
                                    SharePageVerdict::AntiBotChallenge => {
                                        return SoftwareLinkProbeOutcome {
                                            health: SoftwareLinkHealth::Warning,
                                            effective_url: final_url,
                                            detail: "源站需浏览器验证，点击可直接打开".to_owned(),
                                        };
                                    }
                                    SharePageVerdict::ValidShare
                                    | SharePageVerdict::UnrecognizedPage => {}
                                }
                            } else if let Some(dead) = contains_dead_share_phrase(&snippet) {
                                return SoftwareLinkProbeOutcome {
                                    health: SoftwareLinkHealth::Invalid,
                                    effective_url: final_url,
                                    detail: format!("分享已失效（{dead}）"),
                                };
                            }
                        }
                    }
                    return SoftwareLinkProbeOutcome {
                        health: SoftwareLinkHealth::Valid,
                        effective_url: trimmed.to_owned(),
                        detail: "链接有效".to_owned(),
                    };
                } else if matches!(status.as_u16(), 401 | 403 | 405 | 429 | 503) {
                    return SoftwareLinkProbeOutcome {
                        health: SoftwareLinkHealth::Warning,
                        effective_url: trimmed.to_owned(),
                        detail: "源站限制探针，点击可浏览器打开".to_owned(),
                    };
                } else {
                    return SoftwareLinkProbeOutcome {
                        health: SoftwareLinkHealth::Invalid,
                        effective_url: final_url,
                        detail: format!("链接异常 (HTTP {})", status.as_u16()),
                    };
                }
            }
            Err(_) => {
                last_result = SoftwareLinkProbeOutcome {
                    health: SoftwareLinkHealth::Invalid,
                    effective_url: trimmed.to_owned(),
                    detail: "连接超时或无法访问".to_owned(),
                };
            }
        }
    }

    last_result
}

/// 解析蓝奏云单文件分享链接为真实下载直链与真实文件名。
pub fn resolve_lanzou_share(
    share_url: &str,
    extraction_code: &str,
) -> Result<ResolvedLanzouDownload> {
    let trimmed = share_url.trim();
    if !is_lanzou_url(trimmed) {
        bail!("不是有效的蓝奏云链接: {trimmed}");
    }
    if is_lanzou_folder_url(trimmed) {
        bail!("当前链接是蓝奏云文件夹，请使用“批量导入”读取文件夹内软件");
    }

    let client = build_http_client()?;
    let mut jar = BTreeMap::new();
    let (effective_url, share_html) = fetch_with_host_fallback(&client, trimmed, &mut jar)?;
    if detect_antibot_challenge(&share_html) {
        return Err(LanzouParseError::AntiBotChallenge.into());
    }

    let origin = url_origin(&effective_url)?;
    let (mut page_name, mut page_size) = extract_file_page_metadata(&share_html);

    let (ajax_page_url, ajax_html) = if let Some(iframe_src) = extract_iframe_path(&share_html) {
        let iframe_url = join_url(&origin, &iframe_src)?;
        let (final_iframe, _, body) =
            get_following_same_session(&client, &iframe_url, Some(&effective_url), &mut jar)?;
        let (iframe_name, iframe_size) = extract_file_page_metadata(&body);
        if page_name.is_none() {
            page_name = iframe_name;
        }
        if page_size.is_none() {
            page_size = iframe_size;
        }
        (final_iframe, body)
    } else {
        (effective_url.clone(), share_html)
    };

    let ajax_req = extract_ajaxm_request(&ajax_html, extraction_code)?;
    let ajax_endpoint = join_url(&origin, &ajax_req.path)?;

    let mut post_req = client
        .post(&ajax_endpoint)
        .header(ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9,en;q=0.8")
        .header(REFERER, &ajax_page_url)
        .header(ORIGIN, &origin)
        .header("X-Requested-With", "XMLHttpRequest")
        .form(&ajax_req.form);
    if let Some(cookie) = cookie_header_value(&jar) {
        post_req = post_req.header(COOKIE, cookie);
    }
    let post_resp = post_req.send().context("请求蓝奏云 ajaxm.php 接口失败")?;
    collect_cookies(&mut jar, post_resp.headers());
    if !post_resp.status().is_success() {
        bail!("蓝奏云 ajaxm.php 返回异常状态 {}", post_resp.status());
    }
    let json_text = post_resp.text().context("读取 ajaxm.php 响应失败")?;
    let intermediate_url = parse_ajaxm_response(&json_text)?;

    let (final_url, cdn_filename) =
        follow_intermediate_for_cdn_url(&client, &intermediate_url, &ajax_page_url, &mut jar)?;

    let fallback_stem = page_name
        .clone()
        .unwrap_or_else(|| "lanzou_software".to_owned());
    let chosen_name = cdn_filename
        .filter(|n| !n.trim().is_empty())
        .or(page_name)
        .unwrap_or_else(|| fallback_stem.clone());
    let mut safe_filename = sanitize_resolved_filename(&chosen_name, &fallback_stem);
    if validate_download_filename(&safe_filename).is_err() {
        safe_filename = sanitize_resolved_filename("", &fallback_stem);
    }

    Ok(ResolvedLanzouDownload {
        final_url,
        filename: safe_filename,
        file_size: page_size,
        headers: lanzou_download_headers(&effective_url),
    })
}

fn follow_intermediate_for_cdn_url(
    client: &Client,
    intermediate_url: &str,
    referer: &str,
    jar: &mut BTreeMap<String, String>,
) -> Result<(String, Option<String>)> {
    let mut current = intermediate_url.to_owned();
    for hop in 0..4 {
        let mut req = client
            .get(&current)
            .header(USER_AGENT, BROWSER_USER_AGENT)
            .header(ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9,en;q=0.8")
            .header(REFERER, referer)
            // 使用 Range 仅探测前几个字节，避免误下载大文件正文
            .header("Range", "bytes=0-0");
        if let Some(cookie) = cookie_header_value(jar) {
            req = req.header(COOKIE, cookie);
        }
        let resp = req
            .send()
            .with_context(|| format!("获取蓝奏云直链重定向失败 ({current})"))?;
        collect_cookies(jar, resp.headers());

        let disp_name = resp
            .headers()
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_disposition_filename);
        let url_name = extract_filename_from_cdn_url(&current);

        if resp.status().is_redirection() {
            if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                let next = join_url(&current, loc)?;
                let next_name = extract_filename_from_cdn_url(&next)
                    .or(disp_name)
                    .or(url_name);
                // 第二跳以上通常已是签名 CDN 地址，可直接交由 aria2 多线程下载
                if hop >= 1 || next.contains("baidupan.com") || next.contains("develope") {
                    return Ok((next, next_name));
                }
                current = next;
                continue;
            }
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if content_type.contains("text/html") {
            let body = resp.text().unwrap_or_default();
            if detect_antibot_challenge(&body) {
                return Err(LanzouParseError::AntiBotChallenge.into());
            }
            bail!("蓝奏云文件页未返回下载地址（可能需要提取码或触发风控限制）");
        }

        if resp.status().is_success() || resp.status().as_u16() == 206 {
            return Ok((current, disp_name.or(url_name)));
        }
        bail!("蓝奏云直链节点返回状态 {}", resp.status());
    }
    let extracted = extract_filename_from_cdn_url(&current);
    Ok((current, extracted))
}

/// 读取蓝奏云文件夹分享链接中的全部文件列表（支持提取码，自动翻页最多 5 页）。
pub fn resolve_lanzou_folder_items(
    folder_url: &str,
    extraction_code: &str,
) -> Result<Vec<LanzouFolderItem>> {
    let trimmed = folder_url.trim();
    if !is_lanzou_url(trimmed) {
        bail!("不是有效的蓝奏云链接: {trimmed}");
    }
    let client = build_http_client()?;
    let mut jar = BTreeMap::new();
    let (effective_url, html) = fetch_with_host_fallback(&client, trimmed, &mut jar)?;
    if detect_antibot_challenge(&html) {
        return Err(LanzouParseError::AntiBotChallenge.into());
    }
    let origin = url_origin(&effective_url)?;
    let mut folder_req = extract_folder_ajax_request(&html, extraction_code)?;
    let endpoint = join_url(&origin, &folder_req.path)?;

    let mut all_items = Vec::new();
    for page in 1..=5_u32 {
        folder_req.form.insert("pg".to_owned(), page.to_string());
        let mut post_req = client
            .post(&endpoint)
            .header(ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9,en;q=0.8")
            .header(REFERER, &effective_url)
            .header(ORIGIN, &origin)
            .header("X-Requested-With", "XMLHttpRequest")
            .form(&folder_req.form);
        if let Some(cookie) = cookie_header_value(&jar) {
            post_req = post_req.header(COOKIE, cookie);
        }
        let resp = post_req.send().context("请求蓝奏云文件夹列表接口失败")?;
        collect_cookies(&mut jar, resp.headers());
        if !resp.status().is_success() {
            bail!("蓝奏云文件夹接口返回状态 {}", resp.status());
        }
        let json_text = resp.text().context("读取文件夹列表响应失败")?;
        let batch = parse_folder_response(&json_text, &origin)?;
        let count = batch.len();
        all_items.extend(batch);
        if count < 50 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(all_items)
}

fn extract_filename_from_cdn_url(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    for (k, v) in parsed.query_pairs() {
        if k == "fn" || k == "filename" {
            let candidate = v.trim();
            if !candidate.is_empty() && candidate.contains('.') {
                return Some(candidate.to_owned());
            }
        }
    }
    let seg = parsed.path_segments()?.next_back()?.trim();
    if !seg.is_empty() && seg.contains('.') && !seg.eq_ignore_ascii_case("ajaxm.php") {
        return Some(seg.to_owned());
    }
    None
}

fn parse_content_disposition_filename(header_val: &str) -> Option<String> {
    for part in header_val.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("filename*=") {
            let value = rest
                .split("''")
                .nth(1)
                .unwrap_or(rest)
                .trim_matches('"')
                .trim();
            if let Ok(decoded) = percent_decode_utf8(value) {
                if !decoded.trim().is_empty() {
                    return Some(decoded);
                }
            }
        }
    }
    for part in header_val.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("filename=") {
            let value = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !value.is_empty() {
                return Some(percent_decode_utf8(value).unwrap_or_else(|_| value.to_owned()));
            }
        }
    }
    None
}

fn percent_decode_utf8(input: &str) -> std::result::Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_disposition_utf8_and_plain_filenames() {
        assert_eq!(
            parse_content_disposition_filename(
                r#"attachment; filename*=UTF-8''Everything-1.4.1%20%E4%BE%BF%E6%90%BA%E7%89%88.zip"#
            )
            .as_deref(),
            Some("Everything-1.4.1 便携版.zip")
        );
        assert_eq!(
            parse_content_disposition_filename(r#"attachment; filename="7z2408-x64.exe""#)
                .as_deref(),
            Some("7z2408-x64.exe")
        );
    }

    #[test]
    fn extracts_filename_from_cdn_query_or_path() {
        assert_eq!(
            extract_filename_from_cdn_url(
                "https://vip.baidupan.com/abc/file?fn=WeChatSetup.exe&pid=1"
            )
            .as_deref(),
            Some("WeChatSetup.exe")
        );
        assert_eq!(
            extract_filename_from_cdn_url("https://vip.baidupan.com/abc/OfficeTool.7z?sign=xyz")
                .as_deref(),
            Some("OfficeTool.7z")
        );
    }

    #[test]
    fn probe_software_link_rejects_non_http_and_malformed_urls() {
        let bad = probe_software_link("not-a-valid-url", "", &[]);
        assert_eq!(bad.health, SoftwareLinkHealth::Invalid);

        let file_scheme = probe_software_link("file:///C:/Windows/System32/calc.exe", "", &[]);
        assert_eq!(file_scheme.health, SoftwareLinkHealth::Invalid);
    }

    #[test]
    fn decodes_gzipped_lanzou_folder_html_and_classifies_as_valid() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let html = "<html><script>var arg1='D28426D5E3BE965C';</script></html>";
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(html.as_bytes()).unwrap();
        let gz = encoder.finish().unwrap();

        let decoded = decode_response_body_bytes(&gz, true, 64 * 1024);
        assert_eq!(
            classify_lanzou_share_html(&decoded),
            SharePageVerdict::ValidShare
        );
        assert!(!should_send_range_probe(
            "https://www.microsoft.com/zh-cn/download/details.aspx?id=35"
        ));
        assert!(should_send_range_probe("https://down.pixpin.cn/PixPin.zip"));
    }
}
