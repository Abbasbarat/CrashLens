//! Curated Iranian ISP, infrastructure, anti-sanction, and global DNS catalog,
//! parallel UDP 53 latency & DNS-poisoning (`10.10.34.x`) benchmarking,
//! Windows 11 DoH mapping helper, and optimal MTU discovery (`ping -f -l`).

use chrono::Utc;
use core_domain::{
    DnsBenchmarkItem, DnsBenchmarkReport, DnsProfile, LocalizedText, MtuDiscoveryReport,
};
use std::net::Ipv4Addr;
use std::time::Instant;

use super::{is_bogus_ipv4, query_udp_dns_a_timed, run_hidden};

/// Returns all 14 verified DNS resolver profiles (Iran ISP/infra, anti-sanction, global).
pub fn iran_dns_catalog() -> Vec<DnsProfile> {
    vec![
        // --- Iranian ISP & National Infrastructure ---
        DnsProfile {
            id: "mokhaberat".into(),
            name: LocalizedText::new(
                "مخابرات / زیرساخت (DCI / TCI)",
                "Mokhaberat / Infrastructure (DCI)",
            ),
            group: "iran_isp".into(),
            primary: "217.218.127.127".into(),
            secondary: "217.218.155.155".into(),
            doh_template: None,
            note: LocalizedText::new(
                "سرورهای رسمی مخابرات و زیرساخت؛ پایدارترین گزینه برای سایت‌های داخلی و زمان اختلال بین‌الملل.",
                "Official Iran DCI/TCI recursive DNS — most reliable for domestic access during global disruptions.",
            ),
        },
        DnsProfile {
            id: "shatel".into(),
            name: LocalizedText::new("شاتل (Shatel)", "Shatel ISP"),
            group: "iran_isp".into(),
            primary: "85.15.1.14".into(),
            secondary: "85.15.1.15".into(),
            doh_template: None,
            note: LocalizedText::new(
                "کش DNS اختصاصی شاتل؛ بهترین عملکرد را روی اینترنت شاتل دارد (برای دور زدن تحریم نیست).",
                "Shatel's dedicated cache DNS — best latency on Shatel lines (not anti-sanction).",
            ),
        },
        DnsProfile {
            id: "respina".into(),
            name: LocalizedText::new("رسپینا (Respina)", "Respina ISP"),
            group: "iran_isp".into(),
            primary: "81.12.105.62".into(),
            secondary: "217.218.127.127".into(),
            doh_template: None,
            note: LocalizedText::new(
                "DNS شبکه رسپینا همراه با پشتیبان زیرساخت (217.218.127.127)؛ مناسب کاربران سازمانی و خانگی رسپینا.",
                "Respina resolver paired with DCI fallback (217.218.127.127).",
            ),
        },
        DnsProfile {
            id: "asiatech".into(),
            name: LocalizedText::new("آسیاتک (Asiatech)", "Asiatech ISP"),
            group: "iran_isp".into(),
            primary: "185.98.113.113".into(),
            secondary: "185.98.114.114".into(),
            doh_template: None,
            note: LocalizedText::new(
                "سرورهای DNS اختصاصی آسیاتک برای پایداری و سرعت مناسب سایت‌های داخلی.",
                "Asiatech DNS servers for fast domestic resolution on Asiatech lines.",
            ),
        },
        DnsProfile {
            id: "parsonline".into(),
            name: LocalizedText::new("پارس‌آنلاین (ParsOnline)", "ParsOnline ISP"),
            group: "iran_isp".into(),
            primary: "91.99.101.12".into(),
            secondary: "217.218.127.127".into(),
            doh_template: None,
            note: LocalizedText::new(
                "سرور DNS پارس‌آنلاین همراه با پشتیبان مخابرات/زیرساخت.",
                "ParsOnline resolver paired with DCI fallback.",
            ),
        },
        DnsProfile {
            id: "iranet".into(),
            name: LocalizedText::new(
                "پژوهشگاه دانش‌های بنیادین (IPM / Iranet)",
                "IPM / Iranet Research DNS",
            ),
            group: "iran_isp".into(),
            primary: "194.225.152.10".into(),
            secondary: "194.225.152.12".into(),
            doh_template: None,
            note: LocalizedText::new(
                "DNS قدیمی و معتبر شبکه علمی کشور (مناسب عیب‌یابی مسیر داخلی).",
                "Iranet/IPM academic resolvers — useful backup for domestic DNS diagnostics.",
            ),
        },
        // --- Iranian Anti-Sanction & Gaming Resolvers ---
        DnsProfile {
            id: "shecan".into(),
            name: LocalizedText::new("شکن (Shecan)", "Shecan (Anti-Sanction)"),
            group: "iran_anti_sanction".into(),
            primary: "178.22.122.100".into(),
            secondary: "185.51.200.2".into(),
            doh_template: Some("https://free.shecan.ir/dns-query".into()),
            note: LocalizedText::new(
                "پرکاربردترین سرویس ضدتحریم وب، برنامه‌نویسی و ابزارهای هوش مصنوعی روی IP ایران.",
                "Popular Iranian anti-sanction DNS for dev portals & AI services (supports DoH).",
            ),
        },
        DnsProfile {
            id: "403".into(),
            name: LocalizedText::new("۴۰۳ آنلاین (403.online)", "403.online (Anti-Sanction)"),
            group: "iran_anti_sanction".into(),
            primary: "10.202.10.202".into(),
            secondary: "10.202.10.102".into(),
            doh_template: Some("https://dns.403.online/dns-query".into()),
            note: LocalizedText::new(
                "تخصصی برای رفع خطای 403 تحریم روی سرویس‌های برنامه‌نویسی، دانلود و گیم.",
                "Developer & gaming anti-sanction resolver supporting Windows 11 DoH.",
            ),
        },
        DnsProfile {
            id: "electro".into(),
            name: LocalizedText::new("الکترو (Electro)", "Electro (Gaming / Anti-Sanction)"),
            group: "iran_anti_sanction".into(),
            primary: "78.157.42.100".into(),
            secondary: "78.157.42.101".into(),
            doh_template: None,
            note: LocalizedText::new(
                "مناسب برای لانچرهای بازی و رفع تحریم روی اینترنت ثابت (ADSL / VDSL / FTTH).",
                "Popular for gaming launchers and bypassing sanctions on fixed broadband.",
            ),
        },
        DnsProfile {
            id: "radar".into(),
            name: LocalizedText::new("رادار گیم (Radar Game)", "Radar Game"),
            group: "iran_anti_sanction".into(),
            primary: "10.202.10.10".into(),
            secondary: "10.202.10.11".into(),
            doh_template: None,
            note: LocalizedText::new(
                "مخصوص بازی‌های آنلاین و کاهش پینگ (معمولاً بهترین نتیجه روی ایرانسل و همراه اول).",
                "Gaming-focused Iranian resolver (often strongest on mobile carriers).",
            ),
        },
        DnsProfile {
            id: "begzar".into(),
            name: LocalizedText::new("بگذر (Begzar)", "Begzar (Anti-Sanction)"),
            group: "iran_anti_sanction".into(),
            primary: "185.55.226.26".into(),
            secondary: "185.55.225.25".into(),
            doh_template: None,
            note: LocalizedText::new(
                "سبک و سریع برای عبور از تحریم وب و ابزارهای توسعه.",
                "Lightweight Iranian anti-sanction DNS alternative.",
            ),
        },
        // --- Global Public Resolvers ---
        DnsProfile {
            id: "cloudflare".into(),
            name: LocalizedText::new("کلودفلر (Cloudflare)", "Cloudflare Public DNS"),
            group: "global".into(),
            primary: "1.1.1.1".into(),
            secondary: "1.0.0.1".into(),
            doh_template: Some("https://cloudflare-dns.com/dns-query".into()),
            note: LocalizedText::new(
                "سریع‌ترین DNS جهانی؛ با DoH روی ویندوز ۱۱ در برابر مسمومیت DNS مقاوم می‌شود.",
                "Fast global resolver; pair with DoH on Windows 11 to avoid plain UDP 53 hijacking.",
            ),
        },
        DnsProfile {
            id: "google".into(),
            name: LocalizedText::new("گوگل (Google)", "Google Public DNS"),
            group: "global".into(),
            primary: "8.8.8.8".into(),
            secondary: "8.8.4.4".into(),
            doh_template: Some("https://dns.google/dns-query".into()),
            note: LocalizedText::new(
                "پایدارترین DNS عمومی دنیا؛ معمولاً روی بیشتر ISPهای ایران قابل دسترس است.",
                "Highly reliable global DNS with Windows 11 DoH support.",
            ),
        },
        DnsProfile {
            id: "quad9".into(),
            name: LocalizedText::new("کوادناین (Quad9)", "Quad9 Secure DNS"),
            group: "global".into(),
            primary: "9.9.9.9".into(),
            secondary: "149.112.112.112".into(),
            doh_template: Some("https://dns.quad9.net/dns-query".into()),
            note: LocalizedText::new(
                "دارای فیلتر امنیتی مسدودسازی دامنه‌های بدافزار و فیشینگ (پشتیبان DoH).",
                "Security-focused global DNS blocking malicious/phishing domains (supports DoH).",
            ),
        },
    ]
}

/// Looks up one allowlisted DNS profile by ID.
pub fn find_dns_profile(id: &str) -> Option<DnsProfile> {
    let clean = id.trim().to_lowercase();
    iran_dns_catalog().into_iter().find(|p| p.id == clean)
}

fn classify_benchmark(
    profile: DnsProfile,
    global_res: Result<(Vec<Ipv4Addr>, u32), String>,
    domestic_res: Result<(Vec<Ipv4Addr>, u32), String>,
) -> DnsBenchmarkItem {
    let mut poisoned = false;
    let mut global_ok = false;
    let mut domestic_ok = false;
    let mut best_ms: Option<u32> = None;

    if let Ok((ips, ms)) = global_res {
        if ips.iter().any(|ip| is_bogus_ipv4(*ip)) {
            poisoned = true;
        } else if !ips.is_empty() {
            global_ok = true;
            best_ms = Some(best_ms.map_or(ms, |b| b.min(ms)));
        }
    }

    if let Ok((ips, ms)) = domestic_res {
        if ips.iter().any(|ip| is_bogus_ipv4(*ip)) {
            poisoned = true;
        } else if !ips.is_empty() {
            domestic_ok = true;
            best_ms = Some(best_ms.map_or(ms, |b| b.min(ms)));
        }
    }

    let (status, reachable, note) = if poisoned && !global_ok {
        (
            "poisoned",
            domestic_ok,
            LocalizedText::new(
                "پاسخ مشکوک (10.10.34.x) — مسمومیت/فیلتر DNS روی این سرور.",
                "Returned sinkhole IP (10.10.34.x) — plain UDP DNS hijacking detected.",
            ),
        )
    } else if global_ok && domestic_ok {
        (
            "ok",
            true,
            LocalizedText::new(
                format!("سالم (داخلی و خارجی) • {}ms", best_ms.unwrap_or(0)),
                format!("Healthy (Iran & Global) • {}ms", best_ms.unwrap_or(0)),
            ),
        )
    } else if global_ok {
        (
            "ok",
            true,
            LocalizedText::new(
                format!("سالم (خارجی) • {}ms", best_ms.unwrap_or(0)),
                format!("Healthy (Global) • {}ms", best_ms.unwrap_or(0)),
            ),
        )
    } else if domestic_ok {
        (
            "domestic_only",
            true,
            LocalizedText::new(
                format!("فقط داخلی پاسخ داد • {}ms (یا محدود به مشترکین ISP)", best_ms.unwrap_or(0)),
                format!("Domestic only • {}ms (may be ISP-restricted)", best_ms.unwrap_or(0)),
            ),
        )
    } else {
        (
            "timeout",
            false,
            LocalizedText::new(
                "پاسخی دریافت نشد (فیلتر UDP 53، محدود به ISP خودش یا خاموش).",
                "No reply (UDP 53 filtered, ISP-only, or unreachable).",
            ),
        )
    };

    DnsBenchmarkItem {
        profile,
        reachable,
        latency_ms: best_ms,
        global_ok,
        domestic_ok,
        poisoned,
        status: status.into(),
        status_note: note,
    }
}

/// Benchmarks all 14 Iranian & global DNS profiles in parallel via UDP 53.
pub fn run_dns_benchmark() -> DnsBenchmarkReport {
    let now = Utc::now().timestamp_millis();
    let catalog = iran_dns_catalog();

    let items: Vec<DnsBenchmarkItem> = std::thread::scope(|s| {
        let handles: Vec<_> = catalog
            .into_iter()
            .map(|prof| {
                s.spawn(move || {
                    let srv = prof.primary.clone();
                    let global_res = query_udp_dns_a_timed(&srv, "www.google.com", 1600);
                    let domestic_res = query_udp_dns_a_timed(&srv, "digikala.com", 1600);
                    classify_benchmark(prof, global_res, domestic_res)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let fastest_global_id = items
        .iter()
        .filter(|i| i.global_ok && !i.poisoned && i.latency_ms.is_some())
        .min_by_key(|i| i.latency_ms.unwrap_or(u32::MAX))
        .map(|i| i.profile.id.clone());

    let fastest_domestic_id = items
        .iter()
        .filter(|i| i.domestic_ok && i.latency_ms.is_some())
        .min_by_key(|i| i.latency_ms.unwrap_or(u32::MAX))
        .map(|i| i.profile.id.clone());

    let fastest_id = fastest_global_id.clone().or_else(|| fastest_domestic_id.clone());

    DnsBenchmarkReport {
        checked_at_ms: now,
        fastest_id,
        fastest_global_id,
        fastest_domestic_id,
        items,
    }
}

/// Quick smart resolver selector used by `fix-dns-smart`:
/// picks the fastest healthy non-poisoned pair among Cloudflare, Google, Mokhaberat, and Shecan.
/// Returns `None` if all 4 timed out (so working system/VPN DNS is never blindly overwritten).
pub fn pick_best_dns_pair() -> Option<(String, String, String)> {
    let candidates = ["cloudflare", "google", "mokhaberat", "shecan"];
    let results: Vec<(DnsProfile, bool, bool, u32)> = std::thread::scope(|s| {
        let handles: Vec<_> = candidates
            .iter()
            .filter_map(|id| find_dns_profile(id))
            .map(|p| {
                s.spawn(move || {
                    let g = query_udp_dns_a_timed(&p.primary, "www.google.com", 1400);
                    let d = query_udp_dns_a_timed(&p.primary, "digikala.com", 1400);
                    let (g_ok, g_ms) = match g {
                        Ok((ips, ms)) if !ips.is_empty() && !ips.iter().any(|ip| is_bogus_ipv4(*ip)) => (true, ms),
                        _ => (false, u32::MAX),
                    };
                    let (d_ok, d_ms) = match d {
                        Ok((ips, ms)) if !ips.is_empty() && !ips.iter().any(|ip| is_bogus_ipv4(*ip)) => (true, ms),
                        _ => (false, u32::MAX),
                    };
                    (p, g_ok, d_ok, g_ms.min(d_ms))
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    if let Some((best, _, _, _)) = results
        .iter()
        .filter(|(_, g_ok, _, _)| *g_ok)
        .min_by_key(|(_, _, _, ms)| *ms)
    {
        return Some((
            best.primary.clone(),
            best.secondary.clone(),
            best.name.fa.clone(),
        ));
    }
    if let Some((best, _, _, _)) = results
        .iter()
        .filter(|(_, _, d_ok, _)| *d_ok)
        .min_by_key(|(_, _, _, ms)| *ms)
    {
        return Some((
            best.primary.clone(),
            best.secondary.clone(),
            best.name.fa.clone(),
        ));
    }
    None
}

fn parse_ping_mtu_ok(ok: bool, out: &str) -> bool {
    let low = out.to_lowercase();
    ok && low.contains("ttl=")
        && !low.contains("fragment")
        && !low.contains("too big")
        && !low.contains("timed out")
        && !low.contains("unreachable")
        && !low.contains("expired")
        && !low.contains("100% loss")
}

pub(crate) fn read_current_active_mtu() -> Option<u32> {
    let (_, mtu_out) = run_hidden("netsh.exe", &["interface", "ipv4", "show", "subinterfaces"]);
    for line in mtu_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Windows `netsh interface ipv4 show subinterfaces`: MediaSenseState=1 means connected (NOT "connected"!)
        if cols.len() >= 5 && cols[1] == "1" {
            let iface = cols[4..].join(" ").to_lowercase();
            let is_virt = iface.contains("loopback")
                || super::VIRTUAL_KEYWORDS.iter().any(|k| iface.contains(k));
            if !is_virt {
                if let Ok(m) = cols[0].parse::<u32>() {
                    if (576..=9000).contains(&m) {
                        return Some(m);
                    }
                }
            }
        }
    }
    None
}

/// Discovers the optimal MTU (`1280..=1500`) using binary search with `ping -f -l`.
/// Essential on Iranian ADSL/PPPoE lines and VPN tunnels where 1500 silently drops TLS/Cloudflare packets.
pub fn run_mtu_discovery() -> MtuDiscoveryReport {
    let now = Utc::now().timestamp_millis();
    let current_mtu = read_current_active_mtu();
    let targets = ["1.1.1.1", "8.8.8.8", "217.218.127.127"];
    let mut chosen_target: Option<&str> = None;

    for t in targets {
        let (ok, out) = run_hidden("ping.exe", &["-n", "1", "-w", "800", "-f", "-l", "1252", t]);
        if parse_ping_mtu_ok(ok, &out) {
            chosen_target = Some(t);
            break;
        }
    }

    let Some(target) = chosen_target else {
        return MtuDiscoveryReport {
            checked_at_ms: now,
            target: "1.1.1.1".into(),
            current_mtu,
            recommended_mtu: None,
            max_payload: None,
            ok: false,
            summary: LocalizedText::new(
                "تست MTU با ICMP مسدود یا تایم‌اوت شد (روی بعضی VPNها طبیعی است؛ مقدار امن پیشنهادی دستی: 1400 یا 1360).",
                "ICMP MTU probe blocked/timed out (common on some VPNs; manual safe guess: 1400 or 1360).",
            ),
        };
    };

    let t0 = Instant::now();
    let mut low = 1252u32;
    let mut high = 1472u32;
    let mut best = 1252u32;

    while low <= high && t0.elapsed().as_secs() < 12 {
        let mid = (low + high) / 2;
        let ms = mid.to_string();
        let (ok, out) = run_hidden("ping.exe", &["-n", "1", "-w", "700", "-f", "-l", &ms, target]);
        if parse_ping_mtu_ok(ok, &out) {
            best = mid;
            low = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            high = mid - 1;
        }
    }

    let rec_mtu = (best + 28).clamp(1280, 1500);
    let summary = if rec_mtu >= 1492 {
        LocalizedText::new(
            format!("MTU بهینه تا {target}: {rec_mtu} (پشتیبانی کامل شبکه استاندارد — بدون تکه‌تکه شدن)."),
            format!("Optimal MTU to {target}: {rec_mtu} (clean standard MTU, no fragmentation)."),
        )
    } else if rec_mtu >= 1360 {
        LocalizedText::new(
            format!("MTU بهینه تا {target}: {rec_mtu} — مقدار فعلی احتمالاً باعث قطعی/کندی Cloudflare یا VPN می‌شود."),
            format!("Optimal MTU to {target}: {rec_mtu} — lowering from 1500 prevents silent TLS/VPN drops."),
        )
    } else {
        LocalizedText::new(
            format!("MTU بهینه تا {target}: {rec_mtu} (تونل/PPPoE با سربار بالا؛ روی ویندوز یا مودم تنظیم کنید)."),
            format!("Optimal MTU to {target}: {rec_mtu} (heavy VPN/tunnel overhead detected)."),
        )
    };

    MtuDiscoveryReport {
        checked_at_ms: now,
        target: target.into(),
        current_mtu,
        recommended_mtu: Some(rec_mtu),
        max_payload: Some(best),
        ok: true,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_requested_iranian_and_global_dns() {
        let cat = iran_dns_catalog();
        assert_eq!(cat.len(), 14);
        let mok = find_dns_profile("mokhaberat").unwrap();
        assert_eq!(mok.primary, "217.218.127.127");
        assert_eq!(mok.secondary, "217.218.155.155");
        let shatel = find_dns_profile("shatel").unwrap();
        assert_eq!(shatel.primary, "85.15.1.14");
        let respina = find_dns_profile("respina").unwrap();
        assert_eq!(respina.primary, "81.12.105.62");
        assert!(find_dns_profile("shecan").unwrap().doh_template.is_some());
        assert!(find_dns_profile("403").unwrap().doh_template.is_some());
        assert!(find_dns_profile("electro").is_some());
        assert!(find_dns_profile("radar").is_some());
        assert!(find_dns_profile("begzar").is_some());
        for p in cat {
            assert!(p.primary.parse::<Ipv4Addr>().is_ok(), "bad primary {}", p.id);
            assert!(p.secondary.parse::<Ipv4Addr>().is_ok(), "bad secondary {}", p.id);
        }
    }

    #[test]
    fn classifies_poisoned_and_domestic_only_dns_results() {
        let cf = find_dns_profile("cloudflare").unwrap();
        let poisoned = classify_benchmark(
            cf,
            Ok((vec![Ipv4Addr::new(10, 10, 34, 35)], 18)),
            Ok((vec![Ipv4Addr::new(185, 143, 233, 1)], 20)),
        );
        assert_eq!(poisoned.status, "poisoned");
        assert!(poisoned.poisoned);
        assert!(!poisoned.global_ok);
        assert!(poisoned.domestic_ok);

        let mok = find_dns_profile("mokhaberat").unwrap();
        let dom = classify_benchmark(
            mok,
            Err("timeout".into()),
            Ok((vec![Ipv4Addr::new(185, 143, 233, 1)], 15)),
        );
        assert_eq!(dom.status, "domestic_only");
        assert!(dom.reachable);
        assert_eq!(dom.latency_ms, Some(15));
    }

    #[test]
    fn parses_ping_mtu_fragment_replies() {
        assert!(parse_ping_mtu_ok(true, "Reply from 1.1.1.1: bytes=1400 time=42ms TTL=56"));
        assert!(!parse_ping_mtu_ok(true, "Packet needs to be fragmented but DF set."));
        assert!(!parse_ping_mtu_ok(false, "Request timed out."));
    }
}
