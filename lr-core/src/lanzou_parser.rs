//! 本文件核心作用：纯函数式蓝奏云分享链接识别、剪贴板/批量文本解析、HTML/JS脚本参数与AJAX响应解析器（零网络IO）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LanzouParseError {
    InvalidUrl(String),
    AntiBotChallenge,
    MissingAjaxRequest,
    WrongPassword(String),
    ServerRejected(String),
    InvalidResponse(String),
}

impl fmt::Display for LanzouParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "无效的蓝奏云链接: {msg}"),
            Self::AntiBotChallenge => {
                write!(
                    f,
                    "蓝奏云节点触发了人机风控验证（acw_sc__v2 / CAPTCHA），请稍后重试或更换直链"
                )
            }
            Self::MissingAjaxRequest => write!(f, "未在分享页面中找到有效的 ajaxm.php 下载参数"),
            Self::WrongPassword(msg) => write!(f, "提取码错误或已失效: {msg}"),
            Self::ServerRejected(msg) => write!(f, "蓝奏云接口返回错误: {msg}"),
            Self::InvalidResponse(msg) => write!(f, "蓝奏云响应格式无效: {msg}"),
        }
    }
}

impl std::error::Error for LanzouParseError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanzouAjaxRequest {
    pub path: String,
    pub form: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanzouFolderAjaxRequest {
    pub path: String,
    pub form: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanzouFolderItem {
    pub id: String,
    pub name: String,
    pub share_url: String,
    pub size: String,
    pub time: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedShareEntry {
    pub name: String,
    pub url: String,
    pub extraction_code: String,
    pub is_lanzou: bool,
}

/// 蓝奏云内置默认活跃镜像域名列表（按实测连通性与常用可用性排序，遇到屏蔽时依次轮询自愈）。
pub const DEFAULT_LANZOU_MIRROR_DOMAINS: &[&str] = &[
    "www.lanzoum.com",
    "www.lanzouv.com",
    "www.lanzoui.com",
    "www.lanzoux.com",
    "www.lanzouw.com",
    "www.lanzouo.com",
    "www.lanzouj.com",
    "www.lanzouq.com",
    "www.lanzoup.com",
    "www.lanzout.com",
    "www.lanzouu.com",
    "www.lanzoue.com",
    "www.lanzoub.com",
    "www.lanzouy.com",
    "pan.lanzou.com",
    "www.ilanzou.com",
];

/// 判断 URL 是否属于蓝奏云及其各子域名。
pub fn is_lanzou_url(raw_url: &str) -> bool {
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    lower.split('.').any(|segment| {
        segment.starts_with("lanzou")
            || segment == "woozooo"
            || segment == "lanzn"
            || segment == "ilanzou"
            || segment == "lanpw"
    })
}

/// 识别蓝奏云防封伪装域名短链（例如 `http://wwbba.iqiq2.com/b0rb9mlmd`）。
pub fn looks_like_lanzou_share_path(raw_url: &str) -> bool {
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    if !host_lower.starts_with("ww") {
        return false;
    }
    let segments: Vec<&str> = url
        .path_segments()
        .map(|s| s.filter(|seg| !seg.is_empty()).collect())
        .unwrap_or_default();
    if segments.len() != 1 {
        return false;
    }
    let seg = segments[0];
    let seg_lower = seg.to_ascii_lowercase();
    (6..=16).contains(&seg.len())
        && seg.bytes().all(|b| b.is_ascii_alphanumeric())
        && (seg_lower.starts_with("b0")
            || seg_lower.starts_with("b1")
            || seg_lower.starts_with('i'))
}

/// 规范化管理员填入的单个蓝奏云备用域名（可带 `https://` 或路径）。
pub fn normalize_mirror_domain_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    let host = parsed
        .host_str()?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.contains(char::is_whitespace) {
        return None;
    }
    Some(host)
}

/// 判断 URL 是否为蓝奏云、蓝奏伪装短链，或命中管理员自定义蓝奏云备用域名。
pub fn is_lanzou_url_with_custom(raw_url: &str, custom_domains: &[String]) -> bool {
    if is_lanzou_url(raw_url) || looks_like_lanzou_share_path(raw_url) {
        return true;
    }
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    custom_domains.iter().any(|entry| {
        let Some(norm) = normalize_mirror_domain_entry(entry) else {
            return false;
        };
        let root = norm.strip_prefix("www.").unwrap_or(&norm);
        host_lower == norm || host_lower == root || host_lower.ends_with(&format!(".{root}"))
    })
}

/// 判断是否为蓝奏云文件夹分享链接（路径段以 `b0` 开头）。
pub fn is_lanzou_folder_url(raw_url: &str) -> bool {
    if !is_lanzou_url(raw_url) {
        return false;
    }
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return false;
    };
    url.path_segments().is_some_and(|segments| {
        segments.filter(|seg| !seg.is_empty()).any(|seg| {
            let lower = seg.to_ascii_lowercase();
            lower.starts_with("b0") && lower.len() >= 6
        })
    })
}

/// 从 URL 的绝对 origin 提取协议与主机名。
pub fn url_origin(raw_url: &str) -> Result<String, LanzouParseError> {
    let url =
        Url::parse(raw_url.trim()).map_err(|e| LanzouParseError::InvalidUrl(e.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| LanzouParseError::InvalidUrl("missing host".to_owned()))?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{}://{}{}", url.scheme(), host, port))
}

/// 将备用域名改写为蓝奏云标准解析主机 `www.lanzoui.com`。
pub fn rewrite_lanzou_host(raw_url: &str, new_host: &str) -> Option<String> {
    let mut url = Url::parse(raw_url.trim()).ok()?;
    url.set_host(Some(new_host)).ok()?;
    Some(url.into())
}

/// 为同一蓝奏云分享路径生成按优先级排列的候选 URL（原域名 -> 会话可用域名 -> 管理员新增域名 -> 内置域名池）。
pub fn candidate_lanzou_urls(
    raw_url: &str,
    custom_domains: &[String],
    preferred_host: Option<&str>,
) -> Vec<String> {
    let trimmed = raw_url.trim();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_unique = |candidate: String| {
        let key = candidate.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(candidate);
        }
    };

    if !trimmed.is_empty() {
        push_unique(trimmed.to_owned());
    }

    let orig_sub = Url::parse(trimmed).ok().and_then(|u| {
        let host = u.host_str()?.to_ascii_lowercase();
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() >= 3 && !labels[0].is_empty() && labels[0] != "www" {
            Some(labels[0].to_owned())
        } else {
            None
        }
    });

    if let Some(pref) = preferred_host.and_then(normalize_mirror_domain_entry) {
        if let Some(rewritten) = rewrite_lanzou_host(trimmed, &pref) {
            push_unique(rewritten);
        }
    }

    for custom in custom_domains {
        if let Some(norm) = normalize_mirror_domain_entry(custom) {
            if norm.split('.').count() == 2 {
                if let Some(sub) = &orig_sub {
                    if let Some(rewritten) = rewrite_lanzou_host(trimmed, &format!("{sub}.{norm}"))
                    {
                        push_unique(rewritten);
                    }
                }
                if let Some(rewritten) = rewrite_lanzou_host(trimmed, &format!("www.{norm}")) {
                    push_unique(rewritten);
                }
            } else if let Some(rewritten) = rewrite_lanzou_host(trimmed, &norm) {
                push_unique(rewritten);
            }
        }
    }

    let is_personalized_sub = orig_sub
        .as_deref()
        .is_some_and(|sub| !sub.starts_with("ww"));

    for &mirror in DEFAULT_LANZOU_MIRROR_DOMAINS {
        if is_personalized_sub {
            if let (Some(sub), Some(root)) = (&orig_sub, mirror.strip_prefix("www.")) {
                if let Some(rewritten) = rewrite_lanzou_host(trimmed, &format!("{sub}.{root}")) {
                    push_unique(rewritten);
                }
            }
        }
        if let Some(rewritten) = rewrite_lanzou_host(trimmed, mirror) {
            push_unique(rewritten);
        }
    }

    out
}

/// 蓝奏云分享页面HTML判活分类结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharePageVerdict {
    ValidShare,
    AntiBotChallenge,
    DeadShare(String),
    UnrecognizedPage,
}

fn is_lanzou_waf_cookie_gate(lower_html: &str) -> bool {
    lower_html.contains("acw_sc__v2")
        || lower_html.contains("var arg1='")
        || lower_html.contains("var arg1=\"")
}

/// 根据蓝奏云页面返回的 HTML 区分“有效分享”“人机风控”“文件取消/失效”与“未识别页面”。
pub fn classify_lanzou_share_html(html: &str) -> SharePageVerdict {
    for dead_phrase in [
        "文件取消分享了",
        "文件不存在",
        "已经被删除",
        "分享已取消",
        "外链不存在",
        "链接错误",
        "来晚啦",
        "分享的文件已经被取消",
        "该分享已失效",
    ] {
        if html.contains(dead_phrase) {
            return SharePageVerdict::DeadShare(dead_phrase.to_owned());
        }
    }

    if html.contains("请输入验证码") || html.contains("滑动验证") {
        return SharePageVerdict::AntiBotChallenge;
    }

    let lower = html.to_ascii_lowercase();
    if lower.contains("ajaxm.php")
        || lower.contains("filemoreajax.php")
        || lower.contains("<iframe")
        || lower.contains("passwddiv")
        || html.contains("输入密码")
        || lower.contains("class=\"dname\"")
        || html.contains("蓝奏")
        || lower.contains("bakstotre.com")
        || lower.contains("woozooo.com")
        || is_lanzou_waf_cookie_gate(&lower)
    {
        SharePageVerdict::ValidShare
    } else {
        SharePageVerdict::UnrecognizedPage
    }
}

/// 解析单行或剪贴板分享文本（如 `"微信 https://wwp.lanzouv.com/ixxx 密码:6688"`）。
pub fn parse_pasted_share_entry(raw: &str) -> Option<ParsedShareEntry> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return None;
    }
    let re_url = Regex::new(r#"https?://[^\s"'<>|\[\]（）()，；,;]+"#).ok()?;
    let url_match = re_url.find(trimmed)?;
    let url_raw = url_match
        .as_str()
        .trim_end_matches(&['.', ',', ';', '，', '。', '；', ')'][..]);
    if Url::parse(url_raw).is_err() {
        return None;
    }

    let before = trimmed[..url_match.start()].trim();
    let after = trimmed[url_match.end()..].trim();

    let extraction_code = extract_password_from_fragment(after)
        .or_else(|| extract_password_from_fragment(before))
        .unwrap_or_default();

    let mut name = clean_name_fragment(before);
    if name.is_empty() {
        name = infer_name_from_non_password_after(after, &extraction_code);
    }

    Some(ParsedShareEntry {
        name,
        url: url_raw.to_owned(),
        extraction_code,
        is_lanzou: is_lanzou_url(url_raw),
    })
}

/// 批量解析多行分享文本，支持单行混排及两行一组的官方“链接 + 密码”复制格式。
pub fn parse_batch_share_entries(text: &str) -> Vec<ParsedShareEntry> {
    let mut results: Vec<ParsedShareEntry> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if let Some(entry) = parse_pasted_share_entry(line) {
            results.push(entry);
            continue;
        }
        // 处理上一行只有链接、下一行单独写了 `密码：xxxx` 或 `提取码：xxxx` 的情况。
        if let Some(last) = results.last_mut() {
            if last.extraction_code.is_empty() {
                if let Some(code) = extract_explicit_password_only(line) {
                    last.extraction_code = code;
                    continue;
                }
            }
            if last.name.is_empty() && !line.contains("http") && line.chars().count() <= 80 {
                let candidate = clean_name_fragment(line);
                if !candidate.is_empty() {
                    last.name = candidate;
                }
            }
        }
    }
    results
}

fn extract_explicit_password_only(text: &str) -> Option<String> {
    let re =
        Regex::new(r"(?i)(?:密码|提取码|访问码|口令|pwd|code)\s*[:：=]?\s*([A-Za-z0-9]{2,16})")
            .ok()?;
    let caps = re.captures(text)?;
    let code = caps.get(1)?.as_str().trim();
    (!code.is_empty()).then(|| code.to_owned())
}

fn extract_password_from_fragment(fragment: &str) -> Option<String> {
    if fragment.is_empty() {
        return None;
    }
    if let Some(explicit) = extract_explicit_password_only(fragment) {
        return Some(explicit);
    }
    // 兼容空格/竖线直接附带短提取码的格式（例如 `https://wwp.lanzouv.com/ixxxx abcd`）。
    let cleaned = fragment
        .trim_start_matches(&['|', ',', ';', '，', '；', '\t', ' '][..])
        .trim();
    if !cleaned.is_empty()
        && cleaned.len() <= 12
        && !cleaned.contains(char::is_whitespace)
        && cleaned.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Some(cleaned.to_owned());
    }
    None
}

fn clean_name_fragment(fragment: &str) -> String {
    let mut text = fragment.trim();
    for prefix in [
        "链接：",
        "链接:",
        "分享链接：",
        "分享链接:",
        "地址：",
        "地址:",
        "文件：",
        "文件:",
        "软件：",
        "软件:",
        "-",
        "•",
        "*",
    ] {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.trim();
        }
    }
    text = text.trim_end_matches(&[':', '：', '|', '-', ' ', '\t', '，', ','][..]);
    text.trim().chars().take(120).collect()
}

fn infer_name_from_non_password_after(after: &str, code: &str) -> String {
    let trimmed = after
        .trim_start_matches(&['|', ',', ';', '，', '；', ' ', '\t'][..])
        .trim();
    if trimmed.is_empty()
        || (!code.is_empty() && trimmed.eq_ignore_ascii_case(code))
        || extract_explicit_password_only(trimmed).is_some()
    {
        return String::new();
    }
    if trimmed.contains('|') {
        let parts: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if let Some(first) = parts.first() {
            if extract_explicit_password_only(first).is_none() && *first != code {
                return clean_name_fragment(first);
            }
        }
    }
    String::new()
}

/// 去除 HTML 与 JS 注释，防止被蓝奏云注释里的假 `$.ajax` 参数干扰，同时保留字符串字面量内的 `http://`、`https://`。
pub fn strip_js_and_html_comments(input: &str) -> String {
    let re_html_comment = Regex::new(r"(?s)<!--.*?-->").expect("valid regex");
    let without_html = re_html_comment.replace_all(input, "");

    let bytes = without_html.as_bytes();
    let mut out = String::with_capacity(without_html.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                out.push('\\');
                out.push(next as char);
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            let ch = without_html[i..].chars().next().expect("char");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                out.push('\\');
                out.push(next as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            let ch = without_html[i..].chars().next().expect("char");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                // 单行注释，跳过直到换行
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                // 块注释，跳过直到 */
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
        }

        let ch = without_html[i..].chars().next().expect("char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// 检测页面是否被阿里云盾/WAF 阻断（未包含正常下载 ajax 参数却出现 `acw_sc__v2` / `arg1=` / 验证码）。
pub fn detect_antibot_challenge(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let has_waf = is_lanzou_waf_cookie_gate(&lower)
        || (lower.contains("var arg1=") && lower.contains("settimeout"))
        || html.contains("请输入验证码")
        || html.contains("安全验证");
    let has_normal_markers = lower.contains("ajaxm.php")
        || lower.contains("filemoreajax.php")
        || lower.contains("<iframe");
    has_waf && !has_normal_markers
}

/// 从蓝奏云单文件分享页中提取核心下载 `iframe` 相对路径。
pub fn extract_iframe_path(html: &str) -> Option<String> {
    let clean = strip_js_and_html_comments(html);
    let re = Regex::new(r#"(?is)<iframe[^>]+src\s*=\s*["']([^"']+)["']"#).ok()?;
    let mut fallback = None;
    for caps in re.captures_iter(&clean) {
        let src = caps.get(1)?.as_str().trim();
        if src.is_empty()
            || src.contains("about:blank")
            || src.contains("baidu.com")
            || src.contains("google")
        {
            continue;
        }
        if src.contains("/fn?") || src.contains("/tp/") || src.starts_with('/') {
            return Some(src.to_owned());
        }
        if fallback.is_none() {
            fallback = Some(src.to_owned());
        }
    }
    fallback
}

/// 从蓝奏云分享页提取显示文件名与文件大小。
pub fn extract_file_page_metadata(html: &str) -> (Option<String>, Option<String>) {
    let clean = strip_js_and_html_comments(html);
    let name_patterns = [
        r#"class="dname"[^>]*>\s*([^<]+?)\s*<"#,
        r#"<div[^>]+class="[^"]*\bb\b[^"]*"[^>]*>\s*([^<\r\n]+?)\s*<"#,
        r#"id="filename"[^>]*>\s*([^<]+?)\s*<"#,
        r#"<title>\s*([^<\r\n]+?)\s*-\s*蓝奏云\s*</title>"#,
    ];
    let mut found_name = None;
    for pat in name_patterns {
        if let Ok(re) = Regex::new(pat) {
            if let Some(caps) = re.captures(&clean) {
                let candidate = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
                if !candidate.is_empty() && candidate != "蓝奏云" {
                    found_name = Some(html_unescape_basic(candidate));
                    break;
                }
            }
        }
    }

    let size_patterns = [
        r#"文件大小[:：]\s*</span>\s*([^<\r\n]+)"#,
        r#"文件大小[:：]\s*([0-9.]+\s*[KMGTP]?[B])"#,
        r#"大小[:：]\s*([0-9.]+\s*[KMGTP]?[B])"#,
    ];
    let mut found_size = None;
    for pat in size_patterns {
        if let Ok(re) = Regex::new(pat) {
            if let Some(caps) = re.captures(&clean) {
                let candidate = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
                if !candidate.is_empty() {
                    found_size = Some(candidate.to_owned());
                    break;
                }
            }
        }
    }
    (found_name, found_size)
}

fn collect_js_variables(clean: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    if let Ok(re_single) =
        Regex::new(r#"(?m)(?:var|let|const)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'([^'\r\n]*)'\s*;"#)
    {
        for caps in re_single.captures_iter(clean) {
            if let (Some(k), Some(v)) = (caps.get(1), caps.get(2)) {
                vars.insert(k.as_str().to_owned(), v.as_str().to_owned());
            }
        }
    }
    if let Ok(re_double) =
        Regex::new(r#"(?m)(?:var|let|const)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"\r\n]*)"\s*;"#)
    {
        for caps in re_double.captures_iter(clean) {
            if let (Some(k), Some(v)) = (caps.get(1), caps.get(2)) {
                vars.insert(k.as_str().to_owned(), v.as_str().to_owned());
            }
        }
    }
    if let Ok(re_num) =
        Regex::new(r#"(?m)(?:var|let|const)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*;"#)
    {
        for caps in re_num.captures_iter(clean) {
            if let (Some(k), Some(v)) = (caps.get(1), caps.get(2)) {
                vars.entry(k.as_str().to_owned())
                    .or_insert_with(|| v.as_str().to_owned());
            }
        }
    }
    vars
}

fn resolve_js_value(raw_expr: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let trimmed = raw_expr.trim();
    if trimmed.is_empty() {
        return None;
    }
    if ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
        || (trimmed.starts_with('"') && trimmed.ends_with('"')))
        && trimmed.len() >= 2
    {
        return Some(trimmed[1..trimmed.len() - 1].to_owned());
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Some(trimmed.to_owned());
    }
    if let Some(val) = vars.get(trimmed) {
        return Some(val.clone());
    }
    None
}

fn parse_ajax_data_block(
    block: &str,
    vars: &BTreeMap<String, String>,
    password: &str,
) -> BTreeMap<String, String> {
    let mut form = BTreeMap::new();
    let Ok(re_pair) = Regex::new(r#"['"]?([A-Za-z0-9_]+)['"]?\s*:\s*([^,\r\n\}]+)"#) else {
        return form;
    };
    for caps in re_pair.captures_iter(block) {
        let Some(key_m) = caps.get(1) else { continue };
        let Some(val_m) = caps.get(2) else { continue };
        let key = key_m.as_str().trim();
        let raw_val = val_m.as_str().trim();

        if key == "p" || key == "pwd" || raw_val == "pwd" {
            form.insert(key.to_owned(), password.trim().to_owned());
            continue;
        }
        if let Some(resolved) = resolve_js_value(raw_val, vars) {
            form.insert(key.to_owned(), resolved);
        }
    }
    form
}

/// 从单文件分享页或 iframe 页面提取 `/ajaxm.php` POST 请求路径与表单参数。
pub fn extract_ajaxm_request(
    html: &str,
    password: &str,
) -> Result<LanzouAjaxRequest, LanzouParseError> {
    if detect_antibot_challenge(html) {
        return Err(LanzouParseError::AntiBotChallenge);
    }
    let clean = strip_js_and_html_comments(html);
    let vars = collect_js_variables(&clean);

    let re_ajax =
        Regex::new(r#"(?is)url\s*:\s*['"]([^'"]*ajaxm\.php[^'"]*)['"].*?data\s*:\s*\{(.*?)\}"#)
            .expect("valid ajaxm regex");
    if let Some(caps) = re_ajax.captures(&clean) {
        let path = caps
            .get(1)
            .map(|m| m.as_str().trim().to_owned())
            .unwrap_or_else(|| "/ajaxm.php".to_owned());
        let data_block = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let mut form = parse_ajax_data_block(data_block, &vars, password);
        if !form.is_empty() {
            if clean.contains("'pwd'") && !form.contains_key("p") && !form.contains_key("pwd") {
                form.insert("p".to_owned(), password.trim().to_owned());
            }
            return Ok(LanzouAjaxRequest { path, form });
        }
    }

    // 兜底：部分密码页会把 `url` 和 `data` 反向书写，或通过变量拼接。
    let re_alt =
        Regex::new(r#"(?is)data\s*:\s*\{(.*?)\}.*?url\s*:\s*['"]([^'"]*ajaxm\.php[^'"]*)['"]"#)
            .expect("valid alt ajaxm regex");
    if let Some(caps) = re_alt.captures(&clean) {
        let data_block = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let path = caps
            .get(2)
            .map(|m| m.as_str().trim().to_owned())
            .unwrap_or_else(|| "/ajaxm.php".to_owned());
        let form = parse_ajax_data_block(data_block, &vars, password);
        if !form.is_empty() {
            return Ok(LanzouAjaxRequest { path, form });
        }
    }

    Err(LanzouParseError::MissingAjaxRequest)
}

/// 从蓝奏云文件夹分享页提取 `/filemoreajax.php` POST 请求参数。
pub fn extract_folder_ajax_request(
    html: &str,
    password: &str,
) -> Result<LanzouFolderAjaxRequest, LanzouParseError> {
    if detect_antibot_challenge(html) {
        return Err(LanzouParseError::AntiBotChallenge);
    }
    let clean = strip_js_and_html_comments(html);
    let vars = collect_js_variables(&clean);

    let re = Regex::new(
        r#"(?is)url\s*:\s*['"]([^'"]*filemoreajax\.php[^'"]*)['"].*?data\s*:\s*\{(.*?)\}"#,
    )
    .expect("valid folder regex");
    if let Some(caps) = re.captures(&clean) {
        let path = caps
            .get(1)
            .map(|m| m.as_str().trim().to_owned())
            .unwrap_or_else(|| "/filemoreajax.php".to_owned());
        let data_block = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let mut form = parse_ajax_data_block(data_block, &vars, password);
        if !password.trim().is_empty() {
            form.entry("pwd".to_owned())
                .or_insert_with(|| password.trim().to_owned());
        }
        if !form.is_empty() {
            return Ok(LanzouFolderAjaxRequest { path, form });
        }
    }
    Err(LanzouParseError::MissingAjaxRequest)
}

/// 解析 `/ajaxm.php` 返回的 JSON，得到中间跳转直链 `dom + "/file/" + url`。
pub fn parse_ajaxm_response(json_str: &str) -> Result<String, LanzouParseError> {
    let value: serde_json::Value = serde_json::from_str(json_str.trim())
        .map_err(|e| LanzouParseError::InvalidResponse(e.to_string()))?;
    let zt = value
        .get("zt")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0);
    let inf = value
        .get("inf")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    if zt != 1 {
        if inf.contains("密码") {
            return Err(LanzouParseError::WrongPassword(inf));
        }
        let reason = if inf.is_empty() {
            format!("zt={zt}")
        } else {
            inf
        };
        return Err(LanzouParseError::ServerRejected(reason));
    }

    let dom = value
        .get("dom")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LanzouParseError::InvalidResponse("missing dom field".to_owned()))?;
    let file_part = value
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LanzouParseError::InvalidResponse("missing url field".to_owned()))?;

    if file_part.starts_with("http://") || file_part.starts_with("https://") {
        return Ok(file_part.to_owned());
    }
    Ok(format!(
        "{}/file/{}",
        dom.trim_end_matches('/'),
        file_part.trim_start_matches('/')
    ))
}

/// 解析 `/filemoreajax.php` 返回的文件夹文件列表。
pub fn parse_folder_response(
    json_str: &str,
    base_origin: &str,
) -> Result<Vec<LanzouFolderItem>, LanzouParseError> {
    let value: serde_json::Value = serde_json::from_str(json_str.trim())
        .map_err(|e| LanzouParseError::InvalidResponse(e.to_string()))?;
    let zt = value
        .get("zt")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0);
    let info = value
        .get("info")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    if zt == 2 {
        return Ok(Vec::new());
    }
    if zt != 1 {
        if info.contains("密码") {
            return Err(LanzouParseError::WrongPassword(info));
        }
        return Err(LanzouParseError::ServerRejected(if info.is_empty() {
            format!("zt={zt}")
        } else {
            info
        }));
    }
    let Some(items) = value.get("text").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let origin = base_origin.trim_end_matches('/');
    let mut parsed = Vec::with_capacity(items.len());
    for entry in items {
        let id = entry
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let name = entry
            .get("name_all")
            .and_then(|v| v.as_str())
            .map(|s| html_unescape_basic(s.trim()))
            .unwrap_or_default();
        if id.is_empty() || name.is_empty() {
            continue;
        }
        let size = entry
            .get("size")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        let time = entry
            .get("time")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        parsed.push(LanzouFolderItem {
            id: id.to_owned(),
            name,
            share_url: format!("{origin}/{}", id.trim_start_matches('/')),
            size,
            time,
        });
    }
    Ok(parsed)
}

/// 清理从 Content-Disposition 或 URL 提取出的文件名，确保可安全落盘且不含路径穿越字符。
pub fn sanitize_resolved_filename(raw: &str, fallback_stem: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let mut cleaned = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    let cleaned = cleaned.trim().trim_matches('.').to_owned();
    let stem = if cleaned.is_empty() {
        let safe_fallback: String = fallback_stem
            .chars()
            .map(|c| {
                if c.is_control()
                    || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let trimmed_fb = safe_fallback.trim().trim_matches('.');
        if trimmed_fb.is_empty() {
            "package.bin".to_owned()
        } else if trimmed_fb.contains('.') {
            trimmed_fb.to_owned()
        } else {
            format!("{trimmed_fb}.bin")
        }
    } else if cleaned.chars().count() > 180 {
        cleaned.chars().take(180).collect()
    } else {
        cleaned
    };
    stem
}

fn html_unescape_basic(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_lanzou_domains_and_folder_urls() {
        assert!(is_lanzou_url("https://wwp.lanzouv.com/iTest123"));
        assert!(is_lanzou_url("https://www.lanzoui.com/b0abc123"));
        assert!(is_lanzou_url("https://pan.lanzoux.com/tp/iTest"));
        assert!(is_lanzou_url("https://lanzn.com/iTest123"));
        assert!(!is_lanzou_url("https://example.com/setup.exe"));
        assert!(!is_lanzou_url("ftp://wwp.lanzouv.com/iTest"));

        assert!(is_lanzou_folder_url("https://wwp.lanzouv.com/b0abc1234"));
        assert!(!is_lanzou_folder_url("https://wwp.lanzouv.com/iabc1234"));
    }

    #[test]
    fn parses_single_and_multiline_clipboard_shares() {
        let single =
            parse_pasted_share_entry("7-Zip便携版 https://wwp.lanzouv.com/iTest12345 密码: 6688")
                .unwrap();
        assert_eq!(single.name, "7-Zip便携版");
        assert_eq!(single.url, "https://wwp.lanzouv.com/iTest12345");
        assert_eq!(single.extraction_code, "6688");
        assert!(single.is_lanzou);

        let multiline = "\
            # 注释行\n\
            https://wwp.lanzouv.com/iWeChat99\n\
            密码：wx12\n\
            Everything | https://www.voidtools.com/Everything.exe\n";
        let batch = parse_batch_share_entries(multiline);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].url, "https://wwp.lanzouv.com/iWeChat99");
        assert_eq!(batch[0].extraction_code, "wx12");
        assert_eq!(batch[1].name, "Everything");
        assert!(!batch[1].is_lanzou);
    }

    #[test]
    fn strips_commented_decoy_ajax_and_parses_real_ajaxm() {
        let html = r#"
        <html><head><title>Everything-1.4.zip - 蓝奏云</title></head>
        <body>
        <script>
        // $.ajax({ type: 'post', url: '/ajaxm.php', data: { 'action':'downprocess', 'signs':'decoy', 'sign':'decoy' } });
        var wsk_sign = 'REAL_SIGN_99';
        var websignkey = 'KEY_ABC';
        $.ajax({
            type: 'post',
            url: '/ajaxm.php?file=778899',
            data: { 'action':'downprocess', 'signs':wsk_sign, 'sign':'MAIN_SIGN', 'websign':'', 'websignkey':websignkey, 'ves':1 },
            success: function(msg){}
        });
        </script>
        </body></html>
        "#;
        let req = extract_ajaxm_request(html, "").unwrap();
        assert_eq!(req.path, "/ajaxm.php?file=778899");
        assert_eq!(
            req.form.get("signs").map(String::as_str),
            Some("REAL_SIGN_99")
        );
        assert_eq!(req.form.get("sign").map(String::as_str), Some("MAIN_SIGN"));
        assert_eq!(
            req.form.get("websignkey").map(String::as_str),
            Some("KEY_ABC")
        );
        assert_eq!(req.form.get("ves").map(String::as_str), Some("1"));

        let redirect_url = parse_ajaxm_response(
            r#"{"zt":1,"dom":"https:\/\/vip.d0.baidupan.com","url":"?a=1&b=2","inf":0}"#,
        )
        .unwrap();
        assert_eq!(redirect_url, "https://vip.d0.baidupan.com/file/?a=1&b=2");
    }

    #[test]
    fn injects_password_into_protected_file_and_folder_requests() {
        let file_html = r#"
        <script>
        $.ajax({
            type : 'post',
            url : '/ajaxm.php',
            data : { 'action':'downprocess', 'sign':'PWD_SIGN_1', 'p':pwd, 'kd':1 }
        });
        </script>"#;
        let req = extract_ajaxm_request(file_html, "ab88").unwrap();
        assert_eq!(req.form.get("p").map(String::as_str), Some("ab88"));
        assert_eq!(req.form.get("sign").map(String::as_str), Some("PWD_SIGN_1"));

        let folder_html = r#"
        <script>
        var ib01 = '1700000000';
        var kb02 = 'FOLDER_HASH';
        $.ajax({
            type : 'post',
            url : '/filemoreajax.php?file=5566',
            data : { 'lx':2, 'fid':5566, 'uid':'1122', 'pg':1, 'rep':'0', 't':ib01, 'k':kb02, 'up':1, 'ls':1, 'pwd':pwd }
        });
        </script>"#;
        let freq = extract_folder_ajax_request(folder_html, "f999").unwrap();
        assert_eq!(freq.path, "/filemoreajax.php?file=5566");
        assert_eq!(freq.form.get("t").map(String::as_str), Some("1700000000"));
        assert_eq!(freq.form.get("k").map(String::as_str), Some("FOLDER_HASH"));
        assert_eq!(freq.form.get("pwd").map(String::as_str), Some("f999"));

        let items = parse_folder_response(
            r#"{"zt":1,"text":[{"id":"iOne1","name_all":"ToolA.7z","size":"12.4 M","time":"1 天前"}]}"#,
            "https://wwp.lanzouv.com",
        )
        .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].share_url, "https://wwp.lanzouv.com/iOne1");
        assert_eq!(items[0].name, "ToolA.7z");
    }

    #[test]
    fn detects_antibot_challenge_without_solving_it() {
        let waf_html =
            "<html><script>var arg1='1234';document.cookie='acw_sc__v2=...'</script></html>";
        assert!(detect_antibot_challenge(waf_html));
        assert!(matches!(
            extract_ajaxm_request(waf_html, ""),
            Err(LanzouParseError::AntiBotChallenge)
        ));
        // 在前台链接探活语境下，返回 200 且含 var arg1 / acw_sc__v2 的蓝奏节点代表文件夹/分享存活，浏览器可正常打开。
        assert_eq!(
            classify_lanzou_share_html(waf_html),
            SharePageVerdict::ValidShare
        );
        assert_eq!(
            classify_lanzou_share_html("<div>请输入验证码后继续访问</div>"),
            SharePageVerdict::AntiBotChallenge
        );
    }

    #[test]
    fn generates_ordered_mirror_candidates_with_custom_and_preferred_domains() {
        let custom = vec![
            "https://lanzou99.com/abc".to_owned(),
            "pan.mybox.cn".to_owned(),
        ];
        assert_eq!(
            normalize_mirror_domain_entry("https://lanzou99.com/abc").as_deref(),
            Some("lanzou99.com")
        );
        assert!(is_lanzou_url_with_custom(
            "https://sub.lanzou99.com/iTest",
            &custom
        ));
        assert!(is_lanzou_url_with_custom(
            "https://www.ilanzou.com/iTest",
            &[]
        ));
        assert!(is_lanzou_url_with_custom(
            "http://wwbba.iqiq2.com/b0rb9mlmd",
            &[]
        ));
        assert!(!is_lanzou_url_with_custom(
            "https://www.microsoft.com/zh-cn/download/details.aspx?id=35",
            &[]
        ));

        let list = candidate_lanzou_urls(
            "https://wwp.lanzous.com/iTest01",
            &custom,
            Some("www.lanzouw.com"),
        );
        assert_eq!(list[0], "https://wwp.lanzous.com/iTest01");
        assert_eq!(list[1], "https://www.lanzouw.com/iTest01");
        assert!(list.iter().any(|u| u == "https://wwp.lanzou99.com/iTest01"));
        assert!(list.iter().any(|u| u == "https://www.lanzou99.com/iTest01"));
        assert!(list.iter().any(|u| u == "https://pan.mybox.cn/iTest01"));
        assert!(list.iter().any(|u| u == "https://www.lanzoum.com/iTest01"));

        let personalized =
            candidate_lanzou_urls("https://423down.lanzouo.com/b0f2ql3be", &[], None);
        assert_eq!(personalized[0], "https://423down.lanzouo.com/b0f2ql3be");
        assert_eq!(personalized[1], "https://423down.lanzoum.com/b0f2ql3be");
    }

    #[test]
    fn classifies_valid_and_dead_lanzou_share_pages() {
        assert_eq!(
            classify_lanzou_share_html("<div>文件取消分享了，请检查链接</div>"),
            SharePageVerdict::DeadShare("文件取消分享了".into())
        );
        assert_eq!(
            classify_lanzou_share_html("<div id=\"passwddiv\">输入密码下载</div>"),
            SharePageVerdict::ValidShare
        );
        assert_eq!(
            classify_lanzou_share_html(
                "<html><script>var arg1='D28426D5E3BE965C';</script></html>"
            ),
            SharePageVerdict::ValidShare
        );
        assert_eq!(
            classify_lanzou_share_html("<html><body>ISP Parking Page</body></html>"),
            SharePageVerdict::UnrecognizedPage
        );
    }
}
