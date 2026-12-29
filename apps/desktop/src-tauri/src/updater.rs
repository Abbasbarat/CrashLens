use chrono::Utc;
use core_domain::LocalizedText;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_API_URL: &str = "https://api.github.com/repos/Abbasbarat/CrashLens/releases/latest";
pub const RELEASES_PAGE_URL: &str = "https://github.com/Abbasbarat/CrashLens/releases";
const ALLOWED_RELEASE_TAG_PREFIX: &str = "https://github.com/Abbasbarat/CrashLens/releases/tag/";
const MAX_NOTES_CHARS: usize = 600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    /// One of: "up_to_date" | "update_available" | "no_releases" | "rate_limited" | "error"
    pub status: String,
    pub release_name: Option<String>,
    pub published_at: Option<String>,
    pub notes: String,
    pub release_url: Option<String>,
    pub setup_asset_name: Option<String>,
    pub setup_asset_size_bytes: Option<u64>,
    pub checked_at_ms: i64,
    pub message: LocalizedText,
}

/// Parses strict `major.minor.patch` (optional single leading `v`/`V`).
/// Rejects pre-release tags containing `-` (and build metadata containing `+`).
pub fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let trimmed = tag.trim();
    let core = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if core.is_empty() || core.contains('-') || core.contains('+') {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !is_digits(major) || !is_digits(minor) || !is_digits(patch) {
        return None;
    }
    Some((
        major.parse().ok()?,
        minor.parse().ok()?,
        patch.parse().ok()?,
    ))
}

/// Strict allowlist ensuring the browser can only open the Releases page or a release tag URL under `Abbasbarat/CrashLens`.
pub fn is_allowed_release_url(url: &str) -> bool {
    if url.len() > 512 {
        return false;
    }
    let allowed_target = url == RELEASES_PAGE_URL
        || (url.starts_with(ALLOWED_RELEASE_TAG_PREFIX)
            && url.len() > ALLOWED_RELEASE_TAG_PREFIX.len());
    if !allowed_target {
        return false;
    }
    if url.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '\\' | '"' | '\'' | '<' | '>' | '`')
    }) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    if lower.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains(".%2e")
        || lower.contains("%2e.")
        || lower.contains("%252e")
        || lower.contains("%5c")
        || lower.contains("%2f")
    {
        return false;
    }
    true
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let mut chars = trimmed.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}…", prefix.trim_end())
    } else {
        prefix
    }
}

fn pick_setup_asset(val: &Value) -> (Option<String>, Option<u64>) {
    let Some(assets) = val.get("assets").and_then(|a| a.as_array()) else {
        return (None, None);
    };
    let mut fallback: Option<(String, Option<u64>)> = None;
    for item in assets {
        let Some(name) = item.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let size = item.get("size").and_then(|s| s.as_u64());
        if lower.ends_with(".exe") {
            if lower.contains("setup") {
                return (Some(name.to_string()), size);
            }
            if fallback.is_none() {
                fallback = Some((name.to_string(), size));
            }
        }
    }
    match fallback {
        Some((n, s)) => (Some(n), s),
        None => (None, None),
    }
}

fn error_result(current_version: &str, checked_at_ms: i64, fa: String, en: String) -> UpdateCheckResult {
    UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: None,
        update_available: false,
        status: "error".into(),
        release_name: None,
        published_at: None,
        notes: String::new(),
        release_url: Some(RELEASES_PAGE_URL.into()),
        setup_asset_name: None,
        setup_asset_size_bytes: None,
        checked_at_ms,
        message: LocalizedText::new(fa, en),
    }
}

fn parse_status_trailer(line: &str) -> Option<(u16, Option<u16>)> {
    let t = line.trim();
    if let Some((http_s, exit_s)) = t.split_once('|') {
        let http = http_s.trim().parse::<u16>().ok()?;
        let exit = exit_s.trim().parse::<u16>().ok()?;
        Some((http, Some(exit)))
    } else {
        Some((t.parse::<u16>().ok()?, None))
    }
}

pub fn parse_curl_output(raw: &str, current_version: &str, checked_at_ms: i64) -> UpdateCheckResult {
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    let (body, code, curl_exit) = match trimmed.rsplit_once('\n') {
        Some((b, c)) => match parse_status_trailer(c) {
            Some((status, exit)) => (b, status, exit),
            None => (trimmed, 0, None),
        },
        None => match parse_status_trailer(trimmed) {
            Some((status, exit)) => ("", status, exit),
            None => (trimmed, 0, None),
        },
    };

    match code {
        200 => {
            let Ok(val) = serde_json::from_str::<Value>(body) else {
                return error_result(
                    current_version,
                    checked_at_ms,
                    "پاسخ دریافتی از api.github.com قابل خواندن نبود.".into(),
                    "Could not parse JSON response from api.github.com.".into(),
                );
            };
            if val.get("draft").and_then(|v| v.as_bool()) == Some(true)
                || val.get("prerelease").and_then(|v| v.as_bool()) == Some(true)
            {
                return error_result(
                    current_version,
                    checked_at_ms,
                    "آخرین انتشار بازگشتی پایدار نبود (draft یا pre-release).".into(),
                    "Latest release returned by GitHub was not a stable release.".into(),
                );
            }
            let tag = val
                .get("tag_name")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .trim();
            let Some(latest_ver) = parse_semver(tag) else {
                return error_result(
                    current_version,
                    checked_at_ms,
                    "شماره نسخه در آخرین انتشار GitHub معتبر یا پایدار نبود.".into(),
                    "Latest GitHub release tag was not a valid stable version.".into(),
                );
            };
            let Some(cur_ver) = parse_semver(current_version) else {
                return error_result(
                    current_version,
                    checked_at_ms,
                    "شماره نسخه فعلی برنامه قابل مقایسه نبود.".into(),
                    "Current application version could not be parsed.".into(),
                );
            };

            let latest_version = format!("{}.{}.{}", latest_ver.0, latest_ver.1, latest_ver.2);
            let update_available = latest_ver > cur_ver;
            let release_name = val
                .get("name")
                .and_then(|n| n.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let published_at = val
                .get("published_at")
                .and_then(|p| p.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let notes = val
                .get("body")
                .and_then(|b| b.as_str())
                .map(|b| truncate_chars(b, MAX_NOTES_CHARS))
                .unwrap_or_default();
            let release_url = val
                .get("html_url")
                .and_then(|u| u.as_str())
                .filter(|u| is_allowed_release_url(u))
                .map(|u| u.to_string())
                .or_else(|| Some(RELEASES_PAGE_URL.into()));
            let (setup_asset_name, setup_asset_size_bytes) = pick_setup_asset(&val);

            let (status, message) = if update_available {
                (
                    "update_available".to_string(),
                    LocalizedText::new(
                        format!("نسخه جدید v{latest_version} در GitHub منتشر شده است."),
                        format!("New release v{latest_version} is available on GitHub."),
                    ),
                )
            } else {
                (
                    "up_to_date".to_string(),
                    LocalizedText::new(
                        format!("شما از آخرین نسخه پایدار (v{current_version}) استفاده می‌کنید."),
                        format!("You are running the latest stable version (v{current_version})."),
                    ),
                )
            };

            UpdateCheckResult {
                current_version: current_version.to_string(),
                latest_version: Some(latest_version),
                update_available,
                status,
                release_name,
                published_at,
                notes,
                release_url,
                setup_asset_name,
                setup_asset_size_bytes,
                checked_at_ms,
                message,
            }
        }
        404 => UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: None,
            update_available: false,
            status: "no_releases".into(),
            release_name: None,
            published_at: None,
            notes: String::new(),
            release_url: Some(RELEASES_PAGE_URL.into()),
            setup_asset_name: None,
            setup_asset_size_bytes: None,
            checked_at_ms,
            message: LocalizedText::new(
                "هنوز هیچ نسخه رسمی (Release) در مخزن GitHub منتشر نشده است.",
                "No public GitHub release has been published yet.",
            ),
        },
        403 if !body.to_ascii_lowercase().contains("rate limit") => error_result(
            current_version,
            checked_at_ms,
            "دسترسی به api.github.com مسدود شد (HTTP 403 — ممکن است از طرف فایروال، پراکسی یا محدودیت منطقه‌ای باشد).".into(),
            "Access to api.github.com was denied (HTTP 403 — check VPN, proxy, or firewall).".into(),
        ),
        403 | 429 => UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: None,
            update_available: false,
            status: "rate_limited".into(),
            release_name: None,
            published_at: None,
            notes: String::new(),
            release_url: Some(RELEASES_PAGE_URL.into()),
            setup_asset_name: None,
            setup_asset_size_bytes: None,
            checked_at_ms,
            message: LocalizedText::new(
                "محدودیت موقت درخواست‌های GitHub API (Rate Limit — در IPهای اشتراکی VPN سریع‌تر رخ می‌دهد). کمی بعد تلاش کنید یا صفحه Releases را باز کنید.",
                "GitHub API rate limit reached (common on shared VPN exit IPs). Try again later or open the Releases page directly.",
            ),
        },
        0 => {
            let (fa, en) = match curl_exit {
                Some(28) => (
                    "زمان اتصال به api.github.com تمام شد (Timeout). وضعیت اینترنت، VPN یا پراکسی سیستم را بررسی کنید.".into(),
                    "Connection to api.github.com timed out. Check your internet, VPN, or system proxy.".into(),
                ),
                Some(35 | 56) => (
                    "ارتباط امن TLS با api.github.com قطع شد (ممکن است اختلال شبکه/DPI باشد). با VPN/پراکسی یا کمی بعد امتحان کنید.".into(),
                    "TLS connection to api.github.com was reset. Check your VPN, proxy, or network filtering.".into(),
                ),
                Some(60) => (
                    "گواهی امنیتی api.github.com تأیید نشد (احتمال Captive Portal یا پراکسی رهگیر).".into(),
                    "TLS certificate validation failed for api.github.com (possible captive portal or intercepting proxy).".into(),
                ),
                Some(6) => (
                    "نام api.github.com ترجمه نشد (خطای DNS یا آفلاین). اتصال اینترنت و DNS را بررسی کنید.".into(),
                    "Could not resolve api.github.com (DNS failure or offline). Check internet and DNS settings.".into(),
                ),
                _ => (
                    "اتصال به api.github.com برقرار نشد (آفلاین، VPN/پراکسی یا تایم‌اوت).".into(),
                    "Could not reach api.github.com (offline, VPN/system proxy, or timeout).".into(),
                ),
            };
            error_result(current_version, checked_at_ms, fa, en)
        }
        other => error_result(
            current_version,
            checked_at_ms,
            format!("بررسی آپدیت از api.github.com با خطای HTTP {other} روبه‌رو شد."),
            format!("Update check from api.github.com returned HTTP {other}."),
        ),
    }
}

pub fn check_for_update_blocking() -> UpdateCheckResult {
    let now = Utc::now().timestamp_millis();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let ua = format!("User-Agent: CrashLens/{CURRENT_VERSION}");
        let output = Command::new("curl.exe")
            .args([
                "-sS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--connect-timeout",
                "5",
                "--max-time",
                "8",
                "--max-filesize",
                "1048576",
                "-w",
                "\n%{http_code}|%{exitcode}",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "X-GitHub-Api-Version: 2022-11-28",
                "-H",
                &ua,
                REPO_API_URL,
            ])
            .creation_flags(0x0800_0000)
            .output();

        match output {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if !out.status.success() && stdout.trim().is_empty() {
                    return error_result(
                        CURRENT_VERSION,
                        now,
                        "اتصال به api.github.com برقرار نشد (آفلاین، فیلترینگ یا تایم‌اوت).".into(),
                        "Could not connect to api.github.com (offline, blocked, or timed out).".into(),
                    );
                }
                parse_curl_output(&stdout, CURRENT_VERSION, now)
            }
            Err(_) => error_result(
                CURRENT_VERSION,
                now,
                "ابزار داخلی curl.exe برای بررسی api.github.com در دسترس نبود.".into(),
                "Built-in curl.exe was unavailable to contact api.github.com.".into(),
            ),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        error_result(
            CURRENT_VERSION,
            now,
            "بررسی آپدیت فقط روی ویندوز فعال است.".into(),
            "Update check is only supported on Windows.".into(),
        )
    }
}

pub fn open_release_page(url: &str) -> Result<(), String> {
    if !is_allowed_release_url(url) {
        return Err("Refusing to open a URL outside https://github.com/Abbasbarat/CrashLens/".into());
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;

        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        } as isize;
        if res <= 32 {
            return Err(format!("Could not open browser (ShellExecuteW code {res})."));
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Windows only".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_semver_safely() {
        assert_eq!(parse_semver("1.7.0"), Some((1, 7, 0)));
        assert_eq!(parse_semver("v1.10.0"), Some((1, 10, 0)));
        assert_eq!(parse_semver("V2.0.3"), Some((2, 0, 3)));
        assert!(parse_semver("v1.10.0").unwrap() > parse_semver("v1.9.0").unwrap());
        assert_eq!(parse_semver("v1.8.0-beta.1"), None);
        assert_eq!(parse_semver("1.8.0+build123"), None);
        assert_eq!(parse_semver("1.8"), None);
        assert_eq!(parse_semver("1.8.0.1"), None);
        assert_eq!(parse_semver("not-a-version"), None);
    }

    #[test]
    fn enforces_github_release_url_allowlist() {
        assert!(is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases"
        ));
        assert!(is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases/tag/v1.7.1"
        ));
        assert!(!is_allowed_release_url(
            "http://github.com/Abbasbarat/CrashLens/releases"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/OtherUser/CrashLens/releases"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases/../evil"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases?a=1 b=2"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases\\bad"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases\"x"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases\n"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases/%2e%2e/x"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases/tag/.%2e"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases/tag/%252e"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/releases/tag/v1.0%2f../evil"
        ));
        assert!(!is_allowed_release_url(
            "https://github.com/Abbasbarat/CrashLens/blob/main/README.md"
        ));
    }

    #[test]
    fn parses_github_api_statuses_and_assets() {
        let update_json = r#"{
            "tag_name": "v1.10.0",
            "name": "CrashLens v1.10.0",
            "published_at": "2026-12-30T10:00:00Z",
            "html_url": "https://github.com/Abbasbarat/CrashLens/releases/tag/v1.10.0",
            "body": "Bug fixes and driver improvements.",
            "assets": [
                { "name": "CrashLens.exe", "size": 17000000 },
                { "name": "CrashLens-Setup.exe", "size": 5700000 }
            ]
        }
200"#;
        let res = parse_curl_output(update_json, "1.9.0", 123);
        assert_eq!(res.status, "update_available");
        assert!(res.update_available);
        assert_eq!(res.latest_version.as_deref(), Some("1.10.0"));
        assert_eq!(res.setup_asset_name.as_deref(), Some("CrashLens-Setup.exe"));
        assert_eq!(res.setup_asset_size_bytes, Some(5700000));
        assert_eq!(
            res.release_url.as_deref(),
            Some("https://github.com/Abbasbarat/CrashLens/releases/tag/v1.10.0")
        );

        let same_json = r#"{"tag_name":"v1.7.0","html_url":"https://evil.example/x","body":""}
200"#;
        let same = parse_curl_output(same_json, "1.7.0", 123);
        assert_eq!(same.status, "up_to_date");
        assert!(!same.update_available);
        assert_eq!(same.release_url.as_deref(), Some(RELEASES_PAGE_URL));

        let not_found = parse_curl_output("{\"message\":\"Not Found\"}\n404", "1.7.0", 123);
        assert_eq!(not_found.status, "no_releases");
        assert!(!not_found.update_available);

        let limited_403 = parse_curl_output("{\"message\":\"API rate limit exceeded\"}\n403", "1.7.0", 123);
        assert_eq!(limited_403.status, "rate_limited");
        let waf_403 = parse_curl_output("{\"message\":\"Forbidden\"}\n403|0", "1.7.0", 123);
        assert_eq!(waf_403.status, "error");
        let limited_429 = parse_curl_output("\n429", "1.7.0", 123);
        assert_eq!(limited_429.status, "rate_limited");

        let draft_json = r#"{"tag_name":"v2.0.0","draft":true,"html_url":"https://github.com/Abbasbarat/CrashLens/releases/tag/v2.0.0"}
200|0"#;
        assert_eq!(parse_curl_output(draft_json, "1.7.0", 123).status, "error");

        let net_err = parse_curl_output("\n000|28", "1.7.0", 123);
        assert_eq!(net_err.status, "error");
        assert!(net_err.message.en.contains("api.github.com"));
        assert!(net_err.message.en.contains("timed out"));
        let tls_err = parse_curl_output("\n000|35", "1.7.0", 123);
        assert!(tls_err.message.en.contains("TLS"));
    }

    #[test]
    fn truncates_persian_utf8_notes_safely() {
        let long_fa = "بهبود بررسی درایور و سلامت سیستم. ".repeat(40);
        assert!(long_fa.chars().count() > MAX_NOTES_CHARS);
        let body = serde_json::json!({
            "tag_name": "v1.7.1",
            "html_url": "https://github.com/Abbasbarat/CrashLens/releases/tag/v1.7.1",
            "body": long_fa
        });
        let raw = format!("{body}\n200");
        let res = parse_curl_output(&raw, "1.7.0", 123);
        assert_eq!(res.status, "update_available");
        assert!(res.notes.ends_with('…'));
        assert!(res.notes.chars().count() <= MAX_NOTES_CHARS + 1);
    }
}
