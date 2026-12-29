use core_domain::{Incident, RedactionPolicy, SystemSummary};
use once_cell::sync::Lazy;
use regex::Regex;

/// Matches dotted quads only when not preceded by version/driver/build labels.
static IPV4_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
        .unwrap()
});
static IPV6_RE: Lazy<Regex> = Lazy::new(|| {
    // Require either '::' compression OR 4+ colon-separated hex groups so HH:MM:SS timestamps never mask as IPv6.
    Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{0,4}\b|\b::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}\b")
        .unwrap()
});
static VERSION_PREFIX_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:driver|version|ver|build|os|windows|bios|release|kb|v)\.?\s*[:=]?\s*$")
        .unwrap()
});
static WIN_USER_PATH_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)([A-Z]:\\Users\\)([^\\/\r\n]+)").unwrap());
static UNIX_HOME_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(/home/)([^/\r\n]+)").unwrap());
static MAC_USERS_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(/Users/)([^/\r\n]+)").unwrap());

/// Context values stripped when privacy redaction is active.
#[derive(Debug, Clone, Default)]
pub struct RedactionContext {
    pub username: String,
    pub hostname: String,
    pub local_ip: Option<String>,
}

impl From<&SystemSummary> for RedactionContext {
    fn from(sys: &SystemSummary) -> Self {
        Self {
            username: sys.username.clone(),
            hostname: sys.hostname.clone(),
            local_ip: sys.local_ip.clone(),
        }
    }
}

/// Applies the user's privacy redaction policy safely without corrupting normal words
/// or driver/Windows version numbers.
pub fn redact_text(input: &str, policy: &RedactionPolicy, ctx: &RedactionContext) -> String {
    if !policy.enabled {
        return input.to_string();
    }

    let mut out = input.to_string();

    if policy.mask_personal_paths {
        out = WIN_USER_PATH_RE.replace_all(&out, "${1}<USER>").into_owned();
        out = UNIX_HOME_RE.replace_all(&out, "${1}<USER>").into_owned();
        out = MAC_USERS_RE.replace_all(&out, "${1}<USER>").into_owned();
    }

    if policy.mask_hostname && ctx.hostname.len() >= 2 {
        out = replace_word_case_insensitive(&out, &ctx.hostname, "<PC-NAME>");
    }

    if policy.mask_username && ctx.username.len() >= 2 {
        out = replace_word_case_insensitive(&out, &ctx.username, "<USER>");
    }

    if policy.mask_ip {
        if let Some(ip) = &ctx.local_ip {
            if ip.len() >= 4 {
                out = replace_ip_exact(&out, ip, "<LOCAL-IP>");
            }
        }
        out = mask_ipv4_skipping_versions(&out);
        out = IPV6_RE.replace_all(&out, "<IPv6>").into_owned();
    }

    out
}

fn replace_ip_exact(input: &str, needle: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(needle) {
        let before = rest[..pos].chars().next_back();
        let after = rest[pos + needle.len()..].chars().next();
        let boundary_ok = !before.is_some_and(|c| c.is_ascii_digit() || c == '.')
            && !after.is_some_and(|c| c.is_ascii_digit() || c == '.');
        out.push_str(&rest[..pos]);
        if boundary_ok {
            out.push_str(replacement);
        } else {
            out.push_str(needle);
        }
        rest = &rest[pos + needle.len()..];
    }
    out.push_str(rest);
    out
}

fn mask_ipv4_skipping_versions(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last = 0;
    for m in IPV4_RE.find_iter(input) {
        out.push_str(&input[last..m.start()]);
        let mut before_start = m.start().saturating_sub(24);
        while !input.is_char_boundary(before_start) {
            before_start += 1;
        }
        let prefix = &input[before_start..m.start()];
        let is_version = VERSION_PREFIX_RE.is_match(prefix)
            || m.as_str().starts_with("10.0.") && m.as_str().len() <= 12;
        if is_version {
            out.push_str(m.as_str());
        } else {
            out.push_str("<IP>");
        }
        last = m.end();
    }
    out.push_str(&input[last..]);
    out
}

/// Returns a sanitized clone of a `SystemSummary` suitable for PDF/text export.
pub fn redact_system_summary(sys: &SystemSummary, policy: &RedactionPolicy) -> SystemSummary {
    if !policy.enabled {
        return sys.clone();
    }
    let mut out = sys.clone();
    if policy.mask_username {
        out.username = "<USER>".to_string();
    }
    if policy.mask_hostname {
        out.hostname = "<PC-NAME>".to_string();
    }
    if policy.mask_ip && out.local_ip.is_some() {
        out.local_ip = Some("<LOCAL-IP>".to_string());
    }
    out
}

/// Produces a copyable plain-text summary (bilingual) with privacy redaction applied.
pub fn format_incident_text_summary(
    incident: &Incident,
    sys: &SystemSummary,
    lang: core_domain::Language,
    policy: &RedactionPolicy,
) -> String {
    let ctx = RedactionContext::from(sys);
    let safe_sys = redact_system_summary(sys, policy);
    let dump_line = incident
        .dump
        .as_ref()
        .map(|d| redact_text(&d.path, policy, &ctx))
        .unwrap_or_else(|| "—".to_string());
    let ip_str = safe_sys.local_ip.as_deref().unwrap_or("—");
    let first_step = incident
        .fix_steps
        .first()
        .map(|s| s.pick(lang))
        .unwrap_or("—");
    let split_str = incident
        .split
        .iter()
        .map(|s| format!("{} {}%", s.category.label().pick(lang), s.pct))
        .collect::<Vec<_>>()
        .join(" / ");

    match lang {
        core_domain::Language::Fa => format!(
            "=== گزارش CrashLens (۱۰۰٪ آفلاین) ===\n\
سیستم: {} | کاربر: {} | IP: {}\n\
سیستم‌عامل: {} ({})\n\
حادثه: {}\n\
شدت: {} | دسته: {} | اطمینان: {}% ({})\n\
کد خطا: {} | ماژول: {}\n\
Dump: {}\n\
خلاصه: {}\n\
پیشنهاد اول: {}",
            safe_sys.hostname,
            safe_sys.username,
            ip_str,
            safe_sys.os_name,
            safe_sys.os_build,
            redact_text(&incident.title.fa, policy, &ctx),
            incident.severity.label().fa,
            incident.category.label().fa,
            incident.confidence,
            split_str,
            incident.bugcheck_hex.as_deref().unwrap_or("N/A"),
            incident.suspect_module.as_deref().unwrap_or("N/A"),
            dump_line,
            redact_text(&incident.story.fa, policy, &ctx),
            redact_text(first_step, policy, &ctx)
        ),
        core_domain::Language::En => format!(
            "=== CrashLens Report (100% Offline) ===\n\
Host: {} | User: {} | IP: {}\n\
OS: {} ({})\n\
Incident: {}\n\
Severity: {} | Category: {} | Confidence: {}% ({})\n\
BugCheck: {} | Module: {}\n\
Dump: {}\n\
Summary: {}\n\
First Step: {}",
            safe_sys.hostname,
            safe_sys.username,
            ip_str,
            safe_sys.os_name,
            safe_sys.os_build,
            redact_text(&incident.title.en, policy, &ctx),
            incident.severity.label().en,
            incident.category.label().en,
            incident.confidence,
            split_str,
            incident.bugcheck_hex.as_deref().unwrap_or("N/A"),
            incident.suspect_module.as_deref().unwrap_or("N/A"),
            dump_line,
            redact_text(&incident.story.en, policy, &ctx),
            redact_text(first_step, policy, &ctx)
        ),
    }
}

/// Replaces whole words only so short usernames like "ali" or hostnames like "PC"
/// never corrupt words such as "Validity" or "PCIe".
fn replace_word_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let escaped = regex::escape(needle);
    let pattern = format!(r"(?i)(^|[^A-Za-z0-9_])({escaped})($|[^A-Za-z0-9_])");
    match Regex::new(&pattern) {
        Ok(re) => re
            .replace_all(haystack, |caps: &regex::Captures| {
                format!("{}{}{}", &caps[1], replacement, &caps[3])
            })
            .into_owned(),
        Err(_) => haystack.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_paths_host_user_and_ip() {
        let policy = RedactionPolicy::default();
        let ctx = RedactionContext {
            username: "Arash".into(),
            hostname: "ARASH-PC".into(),
            local_ip: Some("192.168.1.42".into()),
        };
        let raw = r"Crash on ARASH-PC at 192.168.1.42 file C:\Users\Arash\Desktop\log.txt user arash";
        let got = redact_text(raw, &policy, &ctx);
        assert!(got.contains("<PC-NAME>"));
        assert!(got.contains("<LOCAL-IP>"));
        assert!(got.contains(r"C:\Users\<USER>\Desktop\log.txt"));
        assert!(!got.to_lowercase().contains("arash"));
    }

    #[test]
    fn avoids_word_corruption_and_version_masking() {
        let policy = RedactionPolicy::default();
        let ctx = RedactionContext {
            username: "ali".into(),
            hostname: "PC".into(),
            local_ip: Some("192.168.1.10".into()),
        };
        let raw = "Validity PCIe driver 32.0.15.66 Build 10.0.190.15 at 12:20:43 IP 192.168.1.10 IPv6 2001:db8::1 user=ali on PC /Users/ali/a /home/ali/b";
        let got = redact_text(raw, &policy, &ctx);
        assert!(got.contains("Validity"));
        assert!(got.contains("PCIe"));
        assert!(got.contains("driver 32.0.15.66"));
        assert!(got.contains("Build 10.0.190.15"));
        assert!(got.contains("at 12:20:43"));
        assert!(got.contains("<LOCAL-IP>"));
        assert!(got.contains("<IPv6>"));
        assert!(got.contains("user=<USER>"));
        assert!(got.contains("on <PC-NAME>"));
        assert!(got.contains("/Users/<USER>/a"));
        assert!(got.contains("/home/<USER>/b"));
    }

    #[test]
    fn preserves_text_when_disabled() {
        let policy = RedactionPolicy {
            enabled: false,
            ..Default::default()
        };
        let ctx = RedactionContext {
            username: "Arash".into(),
            hostname: "ARASH-PC".into(),
            local_ip: Some("192.168.1.42".into()),
        };
        let raw = "Host ARASH-PC 192.168.1.42";
        assert_eq!(redact_text(raw, &policy, &ctx), raw);
    }

    #[test]
    fn handles_persian_utf8_and_exact_local_ip_replacement() {
        let policy = RedactionPolicy::default();
        let ctx = RedactionContext {
            username: "ali".into(),
            hostname: "PC".into(),
            local_ip: Some("10.0.0.1".into()),
        };
        let raw = "گزارش خطای شبکه روی آدرس 10.0.0.1 و سرور 10.0.0.100 ثبت شد";
        let out = redact_text(raw, &policy, &ctx);
        assert!(out.contains("<LOCAL-IP>"));
        assert!(!out.contains("<LOCAL-IP>00"));
    }
}
