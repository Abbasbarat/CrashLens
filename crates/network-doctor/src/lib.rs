//! Native Rust Internet & Network Diagnostics + Safe Reversible Repair engine,
//! adapted from Arahox (`InternetDoctor`) for CrashLens.
//!
//! Every subprocess runs with `CREATE_NO_WINDOW (0x0800_0000)` (zero console flashes),
//! runs read-only probes in parallel (`std::thread::scope`) with tight timeouts,
//! and only applies network fixes when the user explicitly clicks Fix.

mod iran_dns;

pub use iran_dns::{find_dns_profile, iran_dns_catalog, run_dns_benchmark, run_mtu_discovery};

use chrono::{DateTime, Utc};
use core_domain::{
    FixReport, FixStepOutcome, InternetPulse, LocalizedText, NetFinding, NetLevel, NetProbeReport,
    NetworkIdentity, ReachabilityReport, SitePingResult, TracertReport,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const VIRTUAL_KEYWORDS: &[&str] = &[
    "vmware",
    "vethernet",
    "virtualbox",
    "hyper-v",
    "tap-windows",
    "tap-win32",
    "wintun",
    "wireguard",
    "openvpn",
    "hamachi",
    "radmin",
    "softether",
    "zerotier",
    "tailscale",
    "nordlynx",
    "cloudflare warp",
    "anyconnect",
    "pulse secure",
    "globalprotect",
    "fortinet",
    "ssl vpn",
    "nekoray",
    "nekobox",
    "v2ray",
    "xray",
    "sing-box",
    "singbox",
    "sing-tun",
    "clash",
    "mihomo",
    "hiddify",
    "outline",
    "psiphon",
    "lantern",
    "amnezia",
    "proton",
    "mullvad",
    "kerio",
    "windscribe",
    "wan miniport",
    "sstp",
    "l2tp",
    "pptp",
    "ikev2",
    "docker",
    "wsl",
    "bluetooth",
    "npcap",
    "loopback",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct UndoBackup {
    wininet_saved: bool,
    proxy_enable: Option<u32>,
    proxy_server: Option<String>,
    auto_config_url: Option<String>,
    hosts_backup: Option<String>,
    firefox_user_js_path: Option<String>,
    firefox_user_js_existed: bool,
    firefox_user_js_prev: Option<String>,
    ipv6_disabled_components: Option<u32>,
    ipv6_saved: bool,
    mtu_saved: Option<(String, u32)>,
    firewall_saved: bool,
    firewall_prev_policy: Option<String>,
    dns_saved_adapter: Option<String>,
}

fn undo_path() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("CrashLens").join("net-undo.json")
    } else {
        std::env::temp_dir().join("crashlens-net-undo.json")
    }
}

pub fn has_undo_backup() -> bool {
    undo_path().exists()
}

pub fn undo_requires_admin() -> bool {
    let Ok(raw) = std::fs::read_to_string(undo_path()) else {
        return false;
    };
    let Ok(b) = serde_json::from_str::<UndoBackup>(&raw) else {
        return false;
    };
    b.hosts_backup.is_some()
        || b.ipv6_saved
        || b.mtu_saved.is_some()
        || b.dns_saved_adapter.is_some()
        || b.firewall_saved
}

#[cfg(target_os = "windows")]
fn run_hidden(bin: &str, args: &[&str]) -> (bool, String) {
    match Command::new(bin)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            let mut txt = String::from_utf8_lossy(&out.stdout).to_string();
            if !out.status.success() && !out.stderr.is_empty() {
                let err = String::from_utf8_lossy(&out.stderr);
                if txt.trim().is_empty() {
                    txt = err.to_string();
                } else {
                    txt.push_str(&format!("\n{}", err.trim()));
                }
            }
            (out.status.success(), txt)
        }
        Err(e) => (false, format!("failed to launch {bin}: {e}")),
    }
}

#[cfg(not(target_os = "windows"))]
fn run_hidden(_bin: &str, _args: &[&str]) -> (bool, String) {
    (false, "Windows only".into())
}

#[cfg(target_os = "windows")]
fn is_elevated() -> bool {
    let (ok, _) = run_hidden("net.exe", &["session"]);
    ok
}

#[cfg(not(target_os = "windows"))]
fn is_elevated() -> bool {
    false
}

/// Fast, Iran-ISP-safe online check used by the top-bar pill and Mini-Monitor HUD.
/// Accepts IPv4 OR IPv6 DNS answers across multiple domains and falls back to real
/// HTTPS checks when `1.1.1.1:443` / `8.8.8.8:443` are throttled or filtered.
pub fn quick_internet_pulse() -> InternetPulse {
    let now = Utc::now().timestamp_millis();
    let tcp_cf = tcp_connect_ms("1.1.1.1:443", 2000);
    let tcp_gg = if tcp_cf.is_none() {
        tcp_connect_ms("8.8.8.8:443", 2000)
    } else {
        None
    };
    let best_tcp = tcp_cf.or(tcp_gg);

    let global_dns = resolve_first_healthy_domain(&[
        "www.google.com",
        "google.com",
        "www.microsoft.com",
        "cloudflare.com",
    ]);
    let domestic_dns = if global_dns.is_none() {
        resolve_first_healthy_domain(&["digikala.com", "www.aparat.com", "divar.ir"])
    } else {
        None
    };

    if let Some((_, ip)) = global_dns {
        let tcp_ms = best_tcp.or_else(|| tcp_connect_ip_ms(ip, 443, 2200));
        if let Some(ms) = tcp_ms {
            return InternetPulse {
                checked_at_ms: now,
                online: true,
                status: NetLevel::Ok,
                latency_ms: Some(ms),
                label: LocalizedText::new(format!("آنلاین • {ms}ms"), format!("Online • {ms}ms")),
            };
        }
    }

    if let Some((_, ip)) = domestic_dns.or_else(|| resolve_first_healthy_domain(&["digikala.com", "www.aparat.com"])) {
        if let Some(ms) = tcp_connect_ip_ms(ip, 443, 2200) {
            return InternetPulse {
                checked_at_ms: now,
                online: true,
                status: NetLevel::Warning,
                latency_ms: Some(ms),
                label: LocalizedText::new(format!("فقط داخلی • {ms}ms"), format!("Iran Only • {ms}ms")),
            };
        }
    }

    if let Some(ms) = best_tcp {
        InternetPulse {
            checked_at_ms: now,
            online: false,
            status: NetLevel::Warning,
            latency_ms: Some(ms),
            label: LocalizedText::new("مشکل DNS", "DNS Issue"),
        }
    } else {
        InternetPulse {
            checked_at_ms: now,
            online: false,
            status: NetLevel::Error,
            latency_ms: None,
            label: LocalizedText::new("آفلاین", "Offline"),
        }
    }
}

/// Full parallel network & internet diagnostic report covering all Arahox checks.
pub fn run_full_probe() -> NetProbeReport {
    let now = Utc::now().timestamp_millis();

    let (
        adapter_res,
        ping_res,
        tcp_res,
        dns_res,
        hosts_res,
        nrpt_res,
        svc_res,
        proxy_res,
        ff_res,
        ncsi_res,
        tls_res,
        clock_res,
        ipv6_mtu_res,
        fw_res,
        tls12_res,
        apipa_res,
    ) = std::thread::scope(|s| {
        let h_adapters = s.spawn(probe_adapters_and_gateway);
        let h_pings = s.spawn(probe_pings);
        let h_tcp = s.spawn(probe_tcp_443);
        let h_dns = s.spawn(probe_dns_compare);
        let h_hosts = s.spawn(probe_hosts);
        let h_nrpt = s.spawn(probe_nrpt);
        let h_svc = s.spawn(probe_services);
        let h_proxy = s.spawn(probe_proxies);
        let h_ff = s.spawn(probe_firefox_proxy);
        let h_ncsi = s.spawn(probe_http_ncsi);
        let h_tls = s.spawn(probe_https_tls);
        let h_clock = s.spawn(probe_clock);
        let h_ipv6 = s.spawn(probe_ipv6_and_mtu);
        let h_fw = s.spawn(probe_firewall);
        let h_tls12 = s.spawn(probe_tls12_reg);
        let h_apipa = s.spawn(probe_apipa);

        (
            h_adapters.join().unwrap_or_default(),
            h_pings.join().unwrap_or_else(|_| (NetFinding::info("ping", "پینگ", "Ping", "probe failed"), None)),
            h_tcp.join().unwrap_or_else(|_| (NetFinding::info("tcp", "TCP 443", "TCP 443", "probe failed"), None)),
            h_dns.join().unwrap_or_default(),
            h_hosts.join().unwrap_or_else(|_| NetFinding::info("hosts", "فایل Hosts", "Hosts file", "probe failed")),
            h_nrpt.join().unwrap_or_else(|_| NetFinding::info("nrpt", "سیاست NRPT", "NRPT Policy", "probe failed")),
            h_svc.join().unwrap_or_default(),
            h_proxy.join().unwrap_or_default(),
            h_ff.join().unwrap_or_else(|_| NetFinding::info("firefox", "فایرفاکس", "Firefox Proxy", "probe failed")),
            h_ncsi.join().unwrap_or_else(|_| (NetFinding::info("http-ncsi", "تست HTTP", "HTTP / NCSI", "probe failed"), false)),
            h_tls.join().unwrap_or_else(|_| (NetFinding::info("tls", "HTTPS / TLS", "HTTPS / TLS", "probe failed"), false)),
            h_clock.join().unwrap_or_else(|_| NetFinding::info("clock", "ساعت سیستم", "System Clock", "probe failed")),
            h_ipv6.join().unwrap_or_default(),
            h_fw.join().unwrap_or_else(|_| NetFinding::info("firewall", "فایروال", "Firewall", "probe failed")),
            h_tls12.join().unwrap_or_else(|_| NetFinding::info("tls12", "TLS 1.2", "TLS 1.2", "probe failed")),
            h_apipa.join().unwrap_or_else(|_| NetFinding::info("apipa", "DHCP / APIPA", "DHCP / APIPA", "probe failed")),
        )
    });

    let mut findings: Vec<NetFinding> = Vec::new();
    let (adapter_findings, gateway_ip, active_adapter, vpn_adapters) = adapter_res;
    findings.extend(adapter_findings);

    if let Some(gw) = &gateway_ip {
        let gw_ms = ping_host_ms(gw, 900);
        findings.push(if let Some(ms) = gw_ms {
            NetFinding {
                key: "gateway".into(),
                level: NetLevel::Ok,
                title: LocalizedText::new("ارتباط با مودم / روتر (Gateway)", "Gateway Reachability"),
                summary: LocalizedText::new(format!("مودم {gw} در {ms}ms پاسخ داد."), format!("Gateway {gw} replied in {ms}ms.")),
                detail: format!("Default gateway {gw} ICMP reply: {ms} ms"),
                fix_id: None,
                fix_requires_admin: false,
            }
        } else {
            NetFinding {
                key: "gateway".into(),
                level: NetLevel::Warning,
                title: LocalizedText::new("پاسخ ندادن مودم (Gateway)", "Gateway Ping Timeout"),
                summary: LocalizedText::new(format!("مودم {gw} به پینگ پاسخ نداد (ممکن است روی روتر بسته باشد)."), format!("Gateway {gw} did not reply to ping (may be filtered by router/VPN).")),
                detail: format!("Gateway {gw} ICMP timed out (timeout=900ms)"),
                fix_id: None,
                fix_requires_admin: false,
            }
        });
    }

    let (mut ping_finding, ping_ms) = ping_res;
    let (mut tcp_finding, tcp_ms) = tcp_res;
    let (mut ncsi_finding, ncsi_ok) = ncsi_res;
    let (tls_finding, tls_ok) = tls_res;

    let mut dns_res = dns_res;
    let sys_dns_ok = dns_res
        .iter()
        .any(|f| f.key == "dns-system" && f.level == NetLevel::Ok);

    // Reconcile false-positive warnings on restricted ISPs / VPNs when real HTTPS works!
    if tls_ok || ncsi_ok {
        if ping_finding.level == NetLevel::Error || ping_finding.level == NetLevel::Warning {
            ping_finding.level = NetLevel::Info;
            ping_finding.fix_id = None;
            ping_finding.fix_requires_admin = false;
            ping_finding.summary = LocalizedText::new(
                "پینگ ICMP روی این شبکه/VPN بسته است، اما اینترنت HTTPS سالم و باز است.",
                "ICMP ping is filtered on this ISP/VPN, while HTTPS internet is working normally.",
            );
        }
        if tcp_finding.level == NetLevel::Error || tcp_finding.level == NetLevel::Warning {
            tcp_finding.level = NetLevel::Info;
            tcp_finding.fix_id = None;
            tcp_finding.fix_requires_admin = false;
            tcp_finding.summary = LocalizedText::new(
                "اتصال مستقیم به 1.1.1.1/8.8.8.8 محدود است، اما سایت‌های HTTPS باز می‌شوند.",
                "Direct access to 1.1.1.1/8.8.8.8 is throttled/filtered, while HTTPS sites work.",
            );
        }
        if ncsi_finding.key == "http-ncsi"
            && ncsi_finding.level == NetLevel::Warning
            && ncsi_finding.fix_id.as_deref() == Some("fix-dns-smart")
        {
            ncsi_finding.level = NetLevel::Info;
            ncsi_finding.fix_id = None;
            ncsi_finding.fix_requires_admin = false;
            ncsi_finding.summary = LocalizedText::new(
                "تست HTTP ویندوز پاسخ نگرفت، اما سایت‌های HTTPS باز می‌شوند — جای نگرانی نیست.",
                "Microsoft HTTP connect test timed out, while HTTPS sites loaded fine.",
            );
        }
    }

    if sys_dns_ok {
        for f in &mut dns_res {
            if f.key == "dns-udp" && f.level != NetLevel::Ok && !f.detail.contains("10.10.34.") {
                f.level = NetLevel::Info;
                f.fix_id = None;
                f.fix_requires_admin = false;
                f.summary = LocalizedText::new(
                    "DNS مستقیم خارجی (UDP 53) توسط اینترنت/VPN محدود است، اما DNS سیستم سالم است و سایت‌ها باز می‌شوند.",
                    "Direct global UDP 53 queries are filtered by ISP/VPN, yet Windows system DNS resolves normally.",
                );
            }
        }
    }

    findings.push(ping_finding);
    findings.push(tcp_finding);
    findings.extend(dns_res);
    findings.extend(proxy_res);
    findings.push(ff_res);
    findings.push(hosts_res);
    findings.push(nrpt_res);
    findings.extend(svc_res);
    findings.push(ncsi_finding);
    findings.push(tls_finding);
    findings.push(clock_res);
    findings.extend(ipv6_mtu_res);
    findings.push(fw_res);
    findings.push(tls12_res);
    findings.push(apipa_res);

    let latency_ms = tcp_ms.or(ping_ms);
    let internet_open = tls_ok || ncsi_ok || (tcp_ms.is_some() && sys_dns_ok);

    let has_err = findings.iter().any(|f| f.level == NetLevel::Error);
    let has_warn = findings.iter().any(|f| f.level == NetLevel::Warning);
    let overall = if !internet_open && has_err {
        NetLevel::Error
    } else if has_err || has_warn {
        NetLevel::Warning
    } else {
        NetLevel::Ok
    };

    let (headline, explain) = if internet_open && !has_err {
        (
            LocalizedText::new(
                match latency_ms {
                    Some(ms) => format!("اینترنت باز و سالم است ({ms}ms)"),
                    None => "اینترنت باز و متصل است".into(),
                },
                match latency_ms {
                    Some(ms) => format!("Internet is online & healthy ({ms}ms)"),
                    None => "Internet is online & reachable".into(),
                },
            ),
            if has_warn {
                LocalizedText::new(
                    "اتصال اصلی برقرار است، اما چند هشدار جزئی (مثل پروکسی/DNS/تنظیمات مرورگر) شناسایی شد که می‌توانید با یک کلیک بررسی کنید.",
                    "Core connectivity works, with minor configuration warnings worth reviewing below.",
                )
            } else {
                LocalizedText::new(
                    "تمام مسیرهای حیاتی از آداپتور و DNS تا HTTPS و ساعت سیستم بدون مشکل هستند.",
                    "All critical checks from adapter and DNS to HTTPS/TLS and clock passed cleanly.",
                )
            },
        )
    } else if !internet_open && findings.iter().any(|f| f.key.starts_with("proxy-") && f.level == NetLevel::Error) {
        (
            LocalizedText::new("پروکسی محلی یا سیستم مانع باز شدن اینترنت شده", "Stale proxy is blocking internet access"),
            LocalizedText::new(
                "یک تنظیم پروکسی فعال است که به آدرس/پورت خاموش اشاره می‌کند (معمولاً پس از بسته شدن VPN). با «برطرف کردن» آن را بازگردانی کنید.",
                "An active proxy points to an unreachable port (often left over after closing a VPN). Click Fix to clear it safely with undo backup.",
            ),
        )
    } else if !internet_open && findings.iter().any(|f| f.key.starts_with("dns") && f.level == NetLevel::Error) {
        (
            LocalizedText::new("مسیر خام شبکه وصل است اما DNS مشکل دارد", "Raw internet reachable, DNS failing"),
            LocalizedText::new(
                "آی‌پی‌های اینترنتی پاسخ می‌دهند اما ترجمه نام سایت‌ها شکست می‌خورد. Flush DNS یا تنظیم DNS روی 1.1.1.1 / 8.8.8.8 مشکل را حل می‌کند.",
                "Direct IP connections succeed, yet domain resolution fails. Flush DNS or switch to public DNS (1.1.1.1 / 8.8.8.8).",
            ),
        )
    } else {
        (
            LocalizedText::new("اینترنت محدود یا قطع است", "Internet is limited or offline"),
            LocalizedText::new(
                "دسترسی کامل به اینترنت تأیید نشد. کارت‌های قرمز زیر دقیقاً نشان می‌دهند در کدام لایه (مودم، DNS، پروکسی یا سرویس ویندوز) خطا رخ داده است.",
                "Full internet reachability failed. Inspect the red cards below to see the exact failing layer (adapter, DNS, proxy, or service).",
            ),
        )
    };

    findings.sort_by(|a, b| b.level.cmp(&a.level));

    NetProbeReport {
        checked_at_ms: now,
        overall,
        internet_open,
        latency_ms,
        gateway_ip,
        active_adapter,
        vpn_adapters,
        headline,
        explain,
        findings,
        can_undo: has_undo_backup(),
    }
}

/// Returns true if the given allowlisted network fix requires Windows Administrator privileges.
pub fn fix_requires_admin(fix_id: &str) -> bool {
    if let Some(svc) = fix_id.strip_prefix("start-service:") {
        return matches!(svc, "Dnscache" | "NlaSvc" | "BFE" | "Dhcp");
    }
    if let Some(id) = fix_id.strip_prefix("set-dns:") {
        return find_dns_profile(id).is_some();
    }
    if let Some(id) = fix_id.strip_prefix("set-doh:") {
        return find_dns_profile(id).is_some_and(|p| p.doh_template.is_some());
    }
    if let Some(raw_mtu) = fix_id.strip_prefix("set-mtu:") {
        return raw_mtu
            .trim()
            .parse::<u32>()
            .is_ok_and(|m| (1280..=1500).contains(&m));
    }
    matches!(
        fix_id,
        "flush-dns"
            | "clear-winhttp"
            | "set-dns-public"
            | "set-dns-dhcp"
            | "fix-dns-smart"
            | "clean-hosts"
            | "remove-nrpt"
            | "prefer-ipv4"
            | "set-mtu"
            | "allow-outbound"
            | "sync-time"
            | "fix-ncsi"
            | "enable-tls12"
            | "reset-stack"
            | "renew-dhcp"
    )
}

/// Applies one safe network repair action (saving an undo backup when modifying WinINET/Hosts/Firefox/IPv6/MTU/FW).
pub fn apply_network_fix(fix_id: &str) -> FixReport {
    let now = Utc::now().timestamp_millis();
    let admin = is_elevated();
    let mut steps: Vec<FixStepOutcome> = Vec::new();
    let mut needs_admin = false;
    let mut reboot_recommended = false;

    if fix_id == "flush-dns" {
        let (ok, out) = run_hidden("ipconfig.exe", &["/flushdns"]);
        if !ok && !admin && out.to_lowercase().contains("elevation") {
            needs_admin = true;
        }
        steps.push(step_outcome("پاک‌سازی کش DNS ویندوز", "Flush Windows DNS cache", ok, out.trim()));
    } else if fix_id == "renew-dhcp" {
        let (ok_rel, out_rel) = run_hidden("ipconfig.exe", &["/release"]);
        let (ok_ren, out_ren) = run_hidden("ipconfig.exe", &["/renew"]);
        if !ok_ren && !admin && out_ren.to_lowercase().contains("elevation") {
            needs_admin = true;
        }
        steps.push(step_outcome("آزادسازی آدرس قبلی DHCP", "Release DHCP lease", ok_rel, out_rel.trim()));
        steps.push(step_outcome("دریافت IP جدید از مودم/روتر", "Renew DHCP IP lease", ok_ren, out_ren.trim()));
    } else if fix_id == "fix-dns-smart" {
        let (ok_f, out_f) = run_hidden("ipconfig.exe", &["/flushdns"]);
        steps.push(step_outcome("پاک‌سازی کش DNS ویندوز", "Flush Windows DNS cache", ok_f, out_f.trim()));
        if admin {
            let (ok_r, out_r) = run_hidden("ipconfig.exe", &["/registerdns"]);
            steps.push(step_outcome("ثبت مجدد DNS", "Re-register DNS client", ok_r, out_r.trim()));
            let Some((primary, secondary, picked_name)) = iran_dns::pick_best_dns_pair() else {
                steps.push(step_outcome(
                    "هیچ سرور DNS مستقیم پاسخ نداد — تنظیم فعلی سیستم دست‌نخورده ماند",
                    "All UDP 53 probes timed out — left current DNS unchanged",
                    false,
                    "Skipped overwriting DNS to avoid breaking an active VPN or overseas connection. Use the DNS switcher manually if needed.",
                ));
                return FixReport {
                    id: format!("netfix-{now}-fix-dns-smart"),
                    target_key: "net:fix-dns-smart".into(),
                    incident_id: "net-fix-dns-smart".into(),
                    fixed_at_ms: now,
                    success: false,
                    needs_admin: false,
                    reboot_recommended: false,
                    title: LocalizedText::new("گزارش اصلاح هوشمند DNS", "Smart DNS Repair Report"),
                    problem_summary: LocalizedText::new("تمام سرورهای تست UDP 53 تایم‌اوت شدند.", "All UDP 53 test probes timed out."),
                    actions_summary: LocalizedText::new("برای جلوگیری از قطع اتصال، DNS فعلی تغییر نکرد.", "Current DNS preserved safely."),
                    verification: LocalizedText::new("در صورت استفاده از ایران، می‌توانید مخابرات (217.218.127.127) یا DoH را دستی انتخاب کنید.", "Pick Mokhaberat (217.218.127.127) or DoH manually if needed."),
                    steps,
                };
            };
            if let Some(name) = default_physical_adapter() {
                let mut backup = load_backup();
                backup.dns_saved_adapter = Some(name.clone());
                save_backup(&backup);
                let (ok1, out1) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "set", "dns", &format!("name={name}"), "static", &primary, "primary"],
                );
                let (ok2, out2) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "add", "dns", &format!("name={name}"), &secondary, "index=2"],
                );
                steps.push(step_outcome(
                    &format!("تنظیم بهترین DNS ({picked_name}: {primary}) روی {name}"),
                    &format!("Set primary DNS to {primary} ({picked_name}) on {name}"),
                    ok1,
                    out1.trim(),
                ));
                steps.push(step_outcome(
                    &format!("تنظیم DNS کمکی روی {secondary}"),
                    &format!("Set secondary DNS to {secondary}"),
                    ok2,
                    out2.trim(),
                ));
                let _ = run_hidden("ipconfig.exe", &["/flushdns"]);
            } else {
                steps.push(step_outcome(
                    "رد تغییر DNS روی آداپتور VPN",
                    "Skipped modifying VPN adapter DNS",
                    true,
                    "No separate physical adapter found; VPN DNS left untouched to avoid dropping the tunnel.",
                ));
            }
        } else {
            needs_admin = true;
            steps.push(admin_required_step(
                "انتخاب و تنظیم سریع‌ترین DNS سالم (ایران/جهانی)",
                "Auto-pick & apply fastest healthy DNS",
            ));
        }
    } else if let Some(prof_id) = fix_id.strip_prefix("set-dns:") {
        let Some(prof) = find_dns_profile(prof_id) else {
            steps.push(step_outcome("پروفایل DNS نامعتبر", "Invalid DNS profile", false, prof_id));
            return FixReport {
                id: format!("netfix-{now}-bad-dns"),
                target_key: format!("net:{fix_id}"),
                incident_id: format!("net-{fix_id}"),
                fixed_at_ms: now,
                success: false,
                needs_admin: false,
                reboot_recommended: false,
                title: LocalizedText::new("خطا در انتخاب DNS", "Invalid DNS Profile"),
                problem_summary: LocalizedText::new("این شناسه DNS در لیست مجاز نیست.", "Unrecognized DNS profile ID."),
                actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
                verification: LocalizedText::new("تغییری اعمال نشد.", "No change applied."),
                steps,
            };
        };
        if admin {
            if let Some(name) = default_physical_adapter() {
                let mut backup = load_backup();
                backup.dns_saved_adapter = Some(name.clone());
                save_backup(&backup);
                let (ok1, out1) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "set", "dns", &format!("name={name}"), "static", &prof.primary, "primary"],
                );
                let (ok2, out2) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "add", "dns", &format!("name={name}"), &prof.secondary, "index=2"],
                );
                let (f_ok, f_out) = run_hidden("ipconfig.exe", &["/flushdns"]);
                steps.push(step_outcome(
                    &format!("تنظیم {} ({}) روی {name}", prof.name.fa, prof.primary),
                    &format!("Set primary DNS to {} ({}) on {name}", prof.primary, prof.name.en),
                    ok1,
                    out1.trim(),
                ));
                steps.push(step_outcome(
                    &format!("تنظیم DNS کمکی روی {}", prof.secondary),
                    &format!("Set secondary DNS to {}", prof.secondary),
                    ok2,
                    out2.trim(),
                ));
                steps.push(step_outcome("پاک‌سازی کش DNS", "Flush DNS cache", f_ok, f_out.trim()));
            } else {
                steps.push(step_outcome(
                    "رد تغییر DNS روی آداپتور VPN",
                    "Skipped modifying VPN adapter DNS",
                    false,
                    "Only a virtual/VPN adapter was active; leaving DNS unchanged to avoid dropping the VPN tunnel.",
                ));
            }
        } else {
            needs_admin = true;
            steps.push(admin_required_step(
                &format!("تنظیم DNS {} ({} / {})", prof.name.fa, prof.primary, prof.secondary),
                &format!("Set DNS to {} ({} / {})", prof.name.en, prof.primary, prof.secondary),
            ));
        }
    } else if let Some(prof_id) = fix_id.strip_prefix("set-doh:") {
        let Some(prof) = find_dns_profile(prof_id).filter(|p| p.doh_template.is_some()) else {
            steps.push(step_outcome("پروفایل DoH نامعتبر", "Invalid DoH profile", false, prof_id));
            return FixReport {
                id: format!("netfix-{now}-bad-doh"),
                target_key: format!("net:{fix_id}"),
                incident_id: format!("net-{fix_id}"),
                fixed_at_ms: now,
                success: false,
                needs_admin: false,
                reboot_recommended: false,
                title: LocalizedText::new("خطا در تنظیم DoH", "Invalid DoH Profile"),
                problem_summary: LocalizedText::new("این سرور قالب DoH پشتیبانی‌شده ندارد.", "This DNS server has no DoH template."),
                actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
                verification: LocalizedText::new("تغییری اعمال نشد.", "No change applied."),
                steps,
            };
        };
        let tpl = prof.doh_template.clone().unwrap_or_default();
        if admin {
            let ps_script = "$ProgressPreference='SilentlyContinue'; if (-not (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) { Write-Output 'UNSUPPORTED_OS'; exit 2 }; try { foreach ($ip in $env:CL_DOH_IPS.Split(',')) { $t = $ip.Trim(); if (-not $t) { continue }; if (Get-DnsClientDohServerAddress -ServerAddress $t -ErrorAction SilentlyContinue) { Set-DnsClientDohServerAddress -ServerAddress $t -DohTemplate $env:CL_DOH_TPL -AllowFallbackToUdp $True -AutoUpgrade $True -ErrorAction Stop } else { Add-DnsClientDohServerAddress -ServerAddress $t -DohTemplate $env:CL_DOH_TPL -AllowFallbackToUdp $True -AutoUpgrade $True -ErrorAction Stop } }; Write-Output 'OK' } catch { $_.Exception.Message; exit 1 }";
            let doh_ips = format!("{},{}", prof.primary, prof.secondary);
            #[cfg(target_os = "windows")]
            let (doh_ok, doh_out) = match Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script])
                .env("CL_DOH_IPS", &doh_ips)
                .env("CL_DOH_TPL", &tpl)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(o) => {
                    let s = String::from_utf8_lossy(&o.stdout).to_string();
                    let e = String::from_utf8_lossy(&o.stderr).to_string();
                    (o.status.success() && s.trim() == "OK", if s.trim().is_empty() { e } else { s })
                }
                Err(e) => (false, e.to_string()),
            };
            #[cfg(not(target_os = "windows"))]
            let (doh_ok, doh_out) = (false, "Windows only".to_string());

            if doh_out.contains("UNSUPPORTED_OS") {
                steps.push(step_outcome(
                    "DoH سیستمی فقط در ویندوز ۱۱ پشتیبانی می‌شود",
                    "Native DoH requires Windows 11",
                    false,
                    "Use browser Secure DNS (Chrome/Firefox/Edge) on Windows 10.",
                ));
            } else if !doh_ok {
                steps.push(step_outcome(
                    &format!("ثبت DoH برای {} ناموفق بود — تغییر DNS متوقف شد", prof.name.fa),
                    &format!("DoH setup failed for {} — aborted DNS change", prof.name.en),
                    false,
                    doh_out.trim(),
                ));
            } else {
                steps.push(step_outcome(
                    &format!("ثبت و فعال‌سازی DoH (AutoUpgrade) روی {doh_ips}"),
                    &format!("Configured DoH (AutoUpgrade) for {doh_ips}"),
                    true,
                    &tpl,
                ));
                if let Some(name) = default_physical_adapter() {
                    let (ok1, out1) = run_hidden(
                        "netsh.exe",
                        &["interface", "ipv4", "set", "dns", &format!("name={name}"), "static", &prof.primary, "primary"],
                    );
                    if ok1 {
                        let mut backup = load_backup();
                        if backup.dns_saved_adapter.is_none() {
                            backup.dns_saved_adapter = Some(name.clone());
                            save_backup(&backup);
                        }
                        let (ok2, out2) = run_hidden(
                            "netsh.exe",
                            &["interface", "ipv4", "add", "dns", &format!("name={name}"), &prof.secondary, "index=2"],
                        );
                        steps.push(step_outcome(
                            &format!("تنظیم DNS کمکی روی {}", prof.secondary),
                            &format!("Set secondary DNS to {}", prof.secondary),
                            ok2,
                            out2.trim(),
                        ));
                    }
                    steps.push(step_outcome(
                        &format!("تنظیم DNS {} ({}) روی {name}", prof.name.fa, prof.primary),
                        &format!("Set DNS to {} ({}) on {name}", prof.primary, prof.name.en),
                        ok1,
                        out1.trim(),
                    ));
                    let _ = run_hidden("ipconfig.exe", &["/flushdns"]);
                } else {
                    steps.push(step_outcome(
                        "رد تغییر DNS روی آداپتور VPN",
                        "Skipped modifying VPN adapter DNS",
                        false,
                        "DoH registered, but only a virtual/VPN adapter is active.",
                    ));
                }
            }
        } else {
            needs_admin = true;
            steps.push(admin_required_step(
                &format!("فعال‌سازی DoH برای {} ({tpl})", prof.name.fa),
                &format!("Enable DoH for {} ({tpl})", prof.name.en),
            ));
        }
    } else if fix_id == "set-dns-dhcp" {
        if admin {
            if let Some(name) = default_physical_adapter() {
                let (ok1, out1) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "set", "dns", &format!("name={name}"), "dhcp"],
                );
                let (ok2, out2) = run_hidden("ipconfig.exe", &["/flushdns"]);
                steps.push(step_outcome(
                    &format!("بازگردانی DNS به حالت خودکار (DHCP) روی {name}"),
                    &format!("Restore automatic DHCP DNS on {name}"),
                    ok1,
                    out1.trim(),
                ));
                steps.push(step_outcome("پاک‌سازی کش DNS", "Flush DNS cache", ok2, out2.trim()));
            } else {
                steps.push(step_outcome(
                    "کارت شبکه فیزیکی یافت نشد",
                    "No physical adapter found",
                    false,
                    "No active non-VPN adapter available.",
                ));
            }
        } else {
            needs_admin = true;
            steps.push(admin_required_step("بازگردانی DNS به حالت خودکار (DHCP)", "Restore DNS to DHCP"));
        }
    } else if let Some(raw_mtu) = fix_id.strip_prefix("set-mtu:") {
        let Ok(target_mtu) = raw_mtu.trim().parse::<u32>() else {
            steps.push(step_outcome("مقدار MTU نامعتبر", "Invalid MTU value", false, raw_mtu));
            return FixReport {
                id: format!("netfix-{now}-bad-mtu"),
                target_key: format!("net:{fix_id}"),
                incident_id: format!("net-{fix_id}"),
                fixed_at_ms: now,
                success: false,
                needs_admin: false,
                reboot_recommended: false,
                title: LocalizedText::new("مقدار MTU نامعتبر", "Invalid MTU Value"),
                problem_summary: LocalizedText::new("MTU باید بین 1280 تا 1500 باشد.", "MTU must be 1280..=1500."),
                actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
                verification: LocalizedText::new("تغییری اعمال نشد.", "No change applied."),
                steps,
            };
        };
        if !(1280..=1500).contains(&target_mtu) {
            return FixReport {
                id: format!("netfix-{now}-bad-mtu"),
                target_key: format!("net:{fix_id}"),
                incident_id: format!("net-{fix_id}"),
                fixed_at_ms: now,
                success: false,
                needs_admin: false,
                reboot_recommended: false,
                title: LocalizedText::new("مقدار MTU نامعتبر", "Invalid MTU Value"),
                problem_summary: LocalizedText::new("MTU باید بین 1280 تا 1500 باشد.", "MTU must be 1280..=1500."),
                actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
                verification: LocalizedText::new("تغییری اعمال نشد.", "No change applied."),
                steps,
            };
        }
        let clamped = target_mtu;
        if admin {
            if let Some(iface) = default_physical_adapter() {
                let mut backup = load_backup();
                if backup.mtu_saved.is_none() {
                    if let Some(prev) = iran_dns::read_current_active_mtu() {
                        backup.mtu_saved = Some((iface.clone(), prev));
                        save_backup(&backup);
                    }
                }
                let (ok, out) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "set", "subinterface", &iface, &format!("mtu={clamped}"), "store=persistent"],
                );
                steps.push(step_outcome(
                    &format!("تنظیم MTU کارت {iface} روی {clamped}"),
                    &format!("Set MTU on {iface} to {clamped}"),
                    ok,
                    out.trim(),
                ));
            } else {
                steps.push(step_outcome("کارت شبکه فیزیکی یافت نشد", "No physical adapter found", false, "VPN-only active."));
            }
        } else {
            needs_admin = true;
            steps.push(admin_required_step(
                &format!("تنظیم MTU بهینه روی {clamped}"),
                &format!("Set optimal MTU to {clamped}"),
            ));
        }
    } else if fix_id == "clear-wininet" {
        steps.push(fix_clear_wininet());
    } else if fix_id == "fix-firefox" {
        steps.push(fix_firefox_proxy());
    } else if fix_id == "clear-env" {
        steps.push(fix_clear_user_proxy_env());
    } else if fix_id == "clear-winhttp" {
        if admin {
            let (ok, out) = run_hidden("netsh.exe", &["winhttp", "reset", "proxy"]);
            steps.push(step_outcome("بازنشانی پروکسی WinHTTP", "Reset WinHTTP proxy", ok, out.trim()));
        } else {
            needs_admin = true;
            steps.push(admin_required_step("بازنشانی پروکسی WinHTTP", "Reset WinHTTP proxy"));
        }
    } else if let Some(svc) = fix_id.strip_prefix("start-service:") {
        if admin && matches!(svc, "Dnscache" | "NlaSvc" | "BFE" | "Dhcp") {
            let _ = run_hidden("sc.exe", &["config", svc, "start=", "demand"]);
            let (ok, out) = run_hidden("sc.exe", &["start", svc]);
            steps.push(step_outcome(
                &format!("راه‌اندازی سرویس {svc}"),
                &format!("Start service {svc}"),
                ok || out.to_lowercase().contains("already running"),
                out.trim(),
            ));
        } else if !admin {
            needs_admin = true;
            steps.push(admin_required_step(&format!("راه‌اندازی سرویس {svc}"), &format!("Start service {svc}")));
        } else {
            steps.push(step_outcome("سرویس غیرمجاز", "Disallowed service", false, svc));
        }
    } else if fix_id == "set-dns-public" {
        if admin {
            if let Some(name) = default_physical_adapter() {
                let mut backup = load_backup();
                backup.dns_saved_adapter = Some(name.clone());
                save_backup(&backup);
                let (ok1, out1) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "set", "dns", &format!("name={name}"), "static", "1.1.1.1", "primary"],
                );
                let (ok2, out2) = run_hidden(
                    "netsh.exe",
                    &["interface", "ipv4", "add", "dns", &format!("name={name}"), "8.8.8.8", "index=2"],
                );
                steps.push(step_outcome(
                    &format!("تنظیم DNS اولیه روی 1.1.1.1 ({name})"),
                    &format!("Set primary DNS to 1.1.1.1 on {name}"),
                    ok1,
                    out1.trim(),
                ));
                steps.push(step_outcome("تنظیم DNS کمکی روی 8.8.8.8", "Set secondary DNS to 8.8.8.8", ok2, out2.trim()));
                let (f_ok, f_out) = run_hidden("ipconfig.exe", &["/flushdns"]);
                steps.push(step_outcome("پاک‌سازی کش DNS", "Flush DNS cache", f_ok, f_out.trim()));
            } else {
                steps.push(step_outcome(
                    "رد تغییر DNS روی آداپتور VPN",
                    "Skipped modifying VPN adapter DNS",
                    false,
                    "Only a virtual/VPN adapter was active; leaving DNS unchanged to avoid dropping the VPN tunnel.",
                ));
            }
        } else {
            needs_admin = true;
            steps.push(admin_required_step("تنظیم DNS روی 1.1.1.1 / 8.8.8.8", "Set DNS to 1.1.1.1 / 8.8.8.8"));
        }
    } else if fix_id == "clean-hosts" {
        if admin {
            steps.push(fix_clean_hosts());
        } else {
            needs_admin = true;
            steps.push(admin_required_step("پاک‌سازی خطوط مسدودکننده فایل Hosts", "Clean blocking entries from hosts"));
        }
    } else if fix_id == "remove-nrpt" {
        if admin {
            steps.push(fix_remove_nrpt());
            let _ = run_hidden("ipconfig.exe", &["/flushdns"]);
        } else {
            needs_admin = true;
            steps.push(admin_required_step("پاک‌سازی سیاست‌های مزاحم NRPT", "Clear NRPT DNS policies"));
        }
    } else if fix_id == "prefer-ipv4" {
        if admin {
            steps.push(fix_prefer_ipv4());
            reboot_recommended = true;
        } else {
            needs_admin = true;
            steps.push(admin_required_step("دادن اولویت به IPv4", "Prefer IPv4 over IPv6"));
        }
    } else if fix_id == "set-mtu" {
        if admin {
            steps.push(fix_reset_low_mtu());
        } else {
            needs_admin = true;
            steps.push(admin_required_step("تنظیم استاندارد MTU روی 1492", "Reset low interface MTU to 1492"));
        }
    } else if fix_id == "allow-outbound" {
        if admin {
            let (_, prev_pol) = run_hidden("netsh.exe", &["advfirewall", "show", "allprofiles", "firewallpolicy"]);
            let prev_val = prev_pol
                .lines()
                .find(|l| l.to_lowercase().contains("firewall policy"))
                .and_then(|l| l.split_whitespace().last())
                .map(|s| s.to_string());
            let mut backup = load_backup();
            backup.firewall_saved = true;
            backup.firewall_prev_policy = prev_val;
            save_backup(&backup);
            let (ok, out) = run_hidden(
                "netsh.exe",
                &["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"],
            );
            steps.push(step_outcome(
                "مجاز کردن ترافیک خروجی فایروال ویندوز",
                "Allow default outbound firewall traffic",
                ok,
                out.trim(),
            ));
        } else {
            needs_admin = true;
            steps.push(admin_required_step("اصلاح سیاست خروجی فایروال", "Allow firewall outbound traffic"));
        }
    } else if fix_id == "sync-time" {
        if admin {
            let _ = run_hidden("sc.exe", &["start", "w32time"]);
            let (ok, out) = run_hidden("w32tm.exe", &["/resync", "/force"]);
            steps.push(step_outcome("همگام‌سازی ساعت سیستم با اینترنت", "Sync Windows clock", ok, out.trim()));
        } else {
            needs_admin = true;
            steps.push(admin_required_step("همگام‌سازی ساعت سیستم", "Sync Windows clock"));
        }
    } else if fix_id == "fix-ncsi" {
        if admin {
            let (ok1, o1) = run_hidden(
                "reg.exe",
                &[
                    "add",
                    r"HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet",
                    "/v",
                    "EnableActiveProbing",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
            );
            let _ = run_hidden(
                "reg.exe",
                &[
                    "delete",
                    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator",
                    "/v",
                    "NoActiveProbe",
                    "/f",
                ],
            );
            steps.push(step_outcome("فعال‌سازی بررسی اتصال ویندوز (NCSI)", "Enable NCSI active probing", ok1, o1.trim()));
        } else {
            needs_admin = true;
            steps.push(admin_required_step("اصلاح وضعیت NCSI ویندوز", "Repair Windows NCSI probing"));
        }
    } else if fix_id == "enable-tls12" {
        if admin {
            let (ok1, o1) = run_hidden(
                "reg.exe",
                &[
                    "add",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client",
                    "/v",
                    "Enabled",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
            );
            let (ok2, o2) = run_hidden(
                "reg.exe",
                &[
                    "add",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client",
                    "/v",
                    "DisabledByDefault",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ],
            );
            reboot_recommended = true;
            steps.push(step_outcome("فعال‌سازی TLS 1.2 Client", "Enable TLS 1.2 Client", ok1 && ok2, &format!("{o1} {o2}")));
        } else {
            needs_admin = true;
            steps.push(admin_required_step("فعال‌سازی TLS 1.2", "Enable TLS 1.2"));
        }
    } else if fix_id == "reset-stack" {
        if admin {
            let (ok1, o1) = run_hidden("netsh.exe", &["winsock", "reset"]);
            let (ok2, o2) = run_hidden("netsh.exe", &["int", "ip", "reset"]);
            reboot_recommended = true;
            steps.push(step_outcome("بازنشانی Winsock", "Reset Winsock catalog", ok1, o1.trim()));
            steps.push(step_outcome("بازنشانی پشته IP", "Reset TCP/IP stack", ok2, o2.trim()));
        } else {
            needs_admin = true;
            steps.push(admin_required_step("بازنشانی کامل شبکه (Winsock / IP)", "Reset Windows Winsock & IP stack"));
        }
    } else {
        steps.push(step_outcome("اقدام ناشناخته", "Unknown fix", false, fix_id));
    }

    let ok_count = steps.iter().filter(|s| s.ok).count();
    let total = steps.len().max(1);
    let success = ok_count > 0 && !needs_admin;

    FixReport {
        id: format!("netfix-{now}-{}", fix_id.replace(':', "_")),
        target_key: format!("net:{fix_id}"),
        incident_id: format!("net-{fix_id}"),
        fixed_at_ms: now,
        success,
        needs_admin: needs_admin && !admin,
        reboot_recommended,
        title: LocalizedText::new(
            format!("گزارش اصلاح شبکه ({fix_id})"),
            format!("Network Fix Report ({fix_id})"),
        ),
        problem_summary: LocalizedText::new(
            "اصلاح ایمن تنظیم شبکه انتخاب‌شده با قابلیت بازگردانی.",
            "Targeted safe network repair with undo backup where applicable.",
        ),
        actions_summary: LocalizedText::new(
            format!("{ok_count} از {total} گام با موفقیت اجرا شد."),
            format!("{ok_count} of {total} step(s) completed."),
        ),
        verification: if needs_admin && !admin {
            LocalizedText::new(
                "این اقدام نیاز به دسترسی ادمین (Allow) دارد. دکمه «اجرا با دسترسی ادمین» را بزنید تا واقعی انجام شود.",
                "Administrator permission (Allow) is required. Click Enable Admin Mode to run it.",
            )
        } else if ok_count == 0 {
            LocalizedText::new(
                "اصلاح انجام نشد — جزئیات خطا را بالا ببینید.",
                "Repair did not succeed — see step error above.",
            )
        } else if reboot_recommended {
            LocalizedText::new(
                "اصلاح انجام شد. برای اعمال کامل، یک‌بار سیستم را ری‌استارت کنید.",
                "Repair applied. Reboot Windows once for full effect.",
            )
        } else {
            LocalizedText::new(
                "اصلاح انجام شد؛ اکنون «بررسی مجدد اینترنت» را بزنید تا نتیجه تازه تأیید شود.",
                "Repair applied — re-scan Internet to verify connectivity.",
            )
        },
        steps,
    }
}

/// Restores backed-up WinINET proxy, Firefox `user.js`, or `hosts` file saved before the last repair.
pub fn undo_last_network_fix() -> FixReport {
    let now = Utc::now().timestamp_millis();
    let path = undo_path();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return FixReport {
            id: format!("netundo-{now}"),
            target_key: "net:undo".into(),
            incident_id: "net-undo".into(),
            fixed_at_ms: now,
            success: false,
            needs_admin: false,
            reboot_recommended: false,
            title: LocalizedText::new("بازگردانی تنظیمات شبکه", "Undo Network Fix"),
            problem_summary: LocalizedText::new("بکاپی برای بازگردانی یافت نشد.", "No undo backup found."),
            actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
            verification: LocalizedText::new("ابتدا باید یک اصلاح قابل بازگردانی اجرا شده باشد.", "Run a reversible fix first."),
            steps: vec![],
        };
    };

    let mut backup: UndoBackup = match serde_json::from_str(&raw) {
        Ok(b) => b,
        Err(e) => {
            return FixReport {
                id: format!("netundo-{now}"),
                target_key: "net:undo".into(),
                incident_id: "net-undo".into(),
                fixed_at_ms: now,
                success: false,
                needs_admin: false,
                reboot_recommended: false,
                title: LocalizedText::new("فایل بکاپ آسیب دیده است", "Undo Backup Corrupted"),
                problem_summary: LocalizedText::new("فایل net-undo.json قابل خواندن نیست.", &e.to_string()),
                actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
                verification: LocalizedText::new("فایل بکاپ پاک نشد تا بررسی دستی ممکن باشد.", "Backup preserved for manual inspection."),
                steps: vec![],
            };
        }
    };
    let mut steps = Vec::new();
    let admin = is_elevated();
    let mut any_failed = false;

    if backup.wininet_saved {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let mut all_ok = true;
        if let Some(en) = backup.proxy_enable {
            let s = en.to_string();
            let (ok, out) = run_hidden("reg.exe", &["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", &s, "/f"]);
            all_ok &= ok;
            steps.push(step_outcome("بازگردانی ProxyEnable", "Restore ProxyEnable", ok, out.trim()));
        }
        if let Some(srv) = &backup.proxy_server {
            let (ok, out) = run_hidden("reg.exe", &["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", srv, "/f"]);
            all_ok &= ok;
            steps.push(step_outcome("بازگردانی ProxyServer", "Restore ProxyServer", ok, out.trim()));
        }
        if let Some(pac) = &backup.auto_config_url {
            let (ok, out) = run_hidden("reg.exe", &["add", key, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", pac, "/f"]);
            all_ok &= ok;
            steps.push(step_outcome("بازگردانی AutoConfigURL", "Restore AutoConfigURL", ok, out.trim()));
        }
        if all_ok { backup.wininet_saved = false; } else { any_failed = true; }
    }

    if let Some(prev_hosts) = backup.hosts_backup.clone() {
        if admin {
            let hp = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
            match std::fs::write(&hp, &prev_hosts) {
                Ok(_) => {
                    backup.hosts_backup = None;
                    steps.push(step_outcome("بازگردانی فایل hosts", "Restore hosts file", true, "Restored from backup"));
                }
                Err(e) => {
                    any_failed = true;
                    steps.push(step_outcome("بازگردانی فایل hosts", "Restore hosts file", false, &e.to_string()));
                }
            }
        } else {
            any_failed = true;
            steps.push(admin_required_step("بازگردانی فایل hosts", "Restore hosts file"));
        }
    }

    if let Some(ff_path) = backup.firefox_user_js_path.clone() {
        let p = PathBuf::from(&ff_path);
        let safe_ff = is_safe_firefox_user_js(&p);
        let ok = if !safe_ff {
            false
        } else if backup.firefox_user_js_existed {
            std::fs::write(&p, backup.firefox_user_js_prev.clone().unwrap_or_default()).is_ok()
        } else {
            !p.exists() || std::fs::remove_file(&p).is_ok()
        };
        if ok { backup.firefox_user_js_path = None; } else { any_failed = true; }
        steps.push(step_outcome(
            "بازگردانی تنظیمات فایرفاکس",
            "Restore Firefox proxy override",
            ok,
            if safe_ff { &ff_path } else { "Blocked unsafe path outside Firefox Profiles." },
        ));
    }

    if backup.ipv6_saved {
        if admin {
            let key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
            let (ok, out) = if let Some(val) = backup.ipv6_disabled_components {
                let s = val.to_string();
                run_hidden("reg.exe", &["add", key, "/v", "DisabledComponents", "/t", "REG_DWORD", "/d", &s, "/f"])
            } else {
                run_hidden("reg.exe", &["delete", key, "/v", "DisabledComponents", "/f"])
            };
            if ok { backup.ipv6_saved = false; } else { any_failed = true; }
            steps.push(step_outcome("بازگردانی تنظیم IPv6", "Restore IPv6 setting", ok, out.trim()));
        } else {
            any_failed = true;
            steps.push(admin_required_step("بازگردانی تنظیم IPv6", "Restore IPv6 setting"));
        }
    }

    if let Some((iface, prev_mtu)) = backup.mtu_saved.clone() {
        if admin {
            let (ok, out) = run_hidden(
                "netsh.exe",
                &["interface", "ipv4", "set", "subinterface", &iface, &format!("mtu={prev_mtu}"), "store=persistent"],
            );
            if ok { backup.mtu_saved = None; } else { any_failed = true; }
            steps.push(step_outcome("بازگردانی MTU", "Restore interface MTU", ok, out.trim()));
        } else {
            any_failed = true;
            steps.push(admin_required_step("بازگردانی MTU", "Restore interface MTU"));
        }
    }

    if let Some(adapter) = backup.dns_saved_adapter.clone() {
        if admin {
            let (ok, out) = run_hidden(
                "netsh.exe",
                &["interface", "ipv4", "set", "dns", &format!("name={adapter}"), "dhcp"],
            );
            if ok { backup.dns_saved_adapter = None; } else { any_failed = true; }
            steps.push(step_outcome("بازگردانی DNS به حالت خودکار (DHCP)", "Restore DNS to DHCP", ok, out.trim()));
        } else {
            any_failed = true;
            steps.push(admin_required_step("بازگردانی DNS", "Restore DNS"));
        }
    }

    if backup.firewall_saved {
        if admin {
            let policy = backup
                .firewall_prev_policy
                .as_deref()
                .unwrap_or("blockinbound,allowoutbound");
            let (ok, out) = run_hidden(
                "netsh.exe",
                &["advfirewall", "set", "allprofiles", "firewallpolicy", policy],
            );
            if ok { backup.firewall_saved = false; } else { any_failed = true; }
            steps.push(step_outcome("بازگردانی سیاست قبلی فایروال", "Restore previous firewall policy", ok, out.trim()));
        } else {
            any_failed = true;
            steps.push(admin_required_step("بازگردانی سیاست فایروال", "Restore firewall policy"));
        }
    }

    if !any_failed {
        let _ = std::fs::remove_file(&path);
    } else {
        save_backup(&backup);
    }
    let ok_count = steps.iter().filter(|s| s.ok).count();
    let needs_admin = any_failed && !admin;
    FixReport {
        id: format!("netundo-{now}"),
        target_key: "net:undo".into(),
        incident_id: "net-undo".into(),
        fixed_at_ms: now,
        success: ok_count > 0 && !any_failed,
        needs_admin,
        reboot_recommended: false,
        title: LocalizedText::new("گزارش بازگردانی تنظیمات شبکه", "Network Undo Report"),
        problem_summary: LocalizedText::new("تنظیمات قبلی از بکاپ بازیابی شدند.", "Previous network settings restored from backup."),
        actions_summary: LocalizedText::new(format!("{ok_count} مورد بازیابی شد."), format!("{ok_count} item(s) restored.")),
        verification: if any_failed {
            LocalizedText::new(
                "برخی موارد بازگردانی نشدند (نیاز به دسترسی ادمین)؛ فایل بکاپ حفظ شد.",
                "Some items could not be restored (Admin required); backup preserved safely.",
            )
        } else {
            LocalizedText::new("می‌توانید دوباره بررسی اینترنت را اجرا کنید.", "Re-scan Internet to verify the restored state.")
        },
        steps,
    }
}

fn is_safe_firefox_user_js(p: &std::path::Path) -> bool {
    if p.file_name().and_then(|n| n.to_str()) != Some("user.js") {
        return false;
    }
    let Ok(appdata) = std::env::var("APPDATA") else { return false; };
    let Ok(root) = PathBuf::from(appdata).join("Mozilla").join("Firefox").join("Profiles").canonicalize() else {
        return false;
    };
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x0400 != 0 {
                return false;
            }
        }
    }
    let Some(parent) = p.parent() else { return false; };
    let Ok(canon_parent) = parent.canonicalize() else { return false; };
    canon_parent.starts_with(&root)
}

fn load_backup() -> UndoBackup {
    std::fs::read_to_string(undo_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_backup(b: &UndoBackup) {
    let p = undo_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = p.with_extension("json.tmp");
    if let Ok(json) = serde_json::to_string_pretty(b) {
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, &p);
        }
    }
}

fn fix_clear_wininet() -> FixStepOutcome {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut backup = load_backup();
    backup.wininet_saved = true;
    backup.proxy_enable = reg_query_dword(key, "ProxyEnable");
    backup.proxy_server = reg_query_sz(key, "ProxyServer");
    backup.auto_config_url = reg_query_sz(key, "AutoConfigURL");
    save_backup(&backup);

    let (ok, out) = run_hidden("reg.exe", &["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"]);
    let _ = run_hidden("reg.exe", &["delete", key, "/v", "AutoConfigURL", "/f"]);
    step_outcome(
        "غیرفعال‌سازی پروکسی WinINET / سیستم (با بکاپ Undo)",
        "Disable WinINET / system proxy (backup saved)",
        ok,
        out.trim(),
    )
}

fn fix_clear_user_proxy_env() -> FixStepOutcome {
    let mut removed = Vec::new();
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        if reg_query_sz(r"HKCU\Environment", var).is_some() {
            let (ok, _) = run_hidden("reg.exe", &["delete", r"HKCU\Environment", "/v", var, "/f"]);
            if ok {
                removed.push(var);
            }
        }
    }
    if removed.is_empty() {
        step_outcome(
            "پاک‌سازی متغیرهای محیطی پروکسی کاربر",
            "Clear user proxy environment vars",
            true,
            "No user-level proxy vars found (system-level vars require manual/Admin edit).",
        )
    } else {
        step_outcome(
            "پاک‌سازی متغیرهای محیطی پروکسی کاربر",
            "Clear user proxy environment vars",
            true,
            &format!("Removed: {}", removed.join(", ")),
        )
    }
}

fn fix_firefox_proxy() -> FixStepOutcome {
    let Some(profile_dir) = find_firefox_default_profile() else {
        return step_outcome("پروفایل فایرفاکس", "Firefox profile", false, "No Firefox profile found");
    };
    let user_js = profile_dir.join("user.js");
    let prev = std::fs::read_to_string(&user_js).ok();
    let mut backup = load_backup();
    if backup.firefox_user_js_path.is_none() {
        backup.firefox_user_js_path = Some(user_js.to_string_lossy().to_string());
        backup.firefox_user_js_existed = user_js.exists();
        backup.firefox_user_js_prev = prev.clone();
        save_backup(&backup);
    }

    let mut lines: Vec<String> = prev
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.contains("network.proxy.type"))
        .map(|l| l.to_string())
        .collect();
    lines.push("user_pref(\"network.proxy.type\", 0);".into());
    let content = lines.join("\n") + "\n";
    let res = std::fs::write(&user_js, content);
    step_outcome(
        "بازنشانی پروکسی فایرفاکس به مستقیم (حفظ سایر تنظیمات user.js)",
        "Reset Firefox proxy to direct (other user.js prefs preserved)",
        res.is_ok(),
        &user_js.to_string_lossy(),
    )
}

fn fix_clean_hosts() -> FixStepOutcome {
    let hp = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    let Ok(content) = std::fs::read_to_string(&hp) else {
        return step_outcome("خواندن فایل hosts", "Read hosts file", false, "Could not read hosts");
    };
    let mut backup = load_backup();
    backup.hosts_backup = Some(content.clone());
    save_backup(&backup);

    let mut cleaned = Vec::new();
    let mut changed = 0u32;
    for line in content.lines() {
        let trim = line.trim();
        if !trim.starts_with('#') && hosts_line_blocks_web(trim) {
            cleaned.push(format!("# [CrashLens backup] {line}"));
            changed += 1;
        } else {
            cleaned.push(line.to_string());
        }
    }
    let out = cleaned.join("\r\n") + "\r\n";
    match std::fs::write(&hp, out) {
        Ok(_) => step_outcome(
            "کامنت‌کردن خطوط مسدودکننده در hosts",
            "Comment blocking entries in hosts",
            true,
            &format!("Commented {changed} line(s) safely."),
        ),
        Err(e) => step_outcome("نوشتن فایل hosts", "Write hosts file", false, &e.to_string()),
    }
}

fn fix_remove_nrpt() -> FixStepOutcome {
    let mut removed = 0u32;
    let mut failed = 0u32;
    for key in [
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
    ] {
        let (_, out) = run_hidden("reg.exe", &["query", key]);
        for line in out.lines() {
            let sub = line.trim();
            if sub.contains("DnsPolicyConfig\\") {
                let (ok, _) = run_hidden("reg.exe", &["delete", sub, "/f"]);
                if ok {
                    removed += 1;
                } else {
                    failed += 1;
                }
            }
        }
    }
    step_outcome(
        "حذف سیاست‌های مسدودکننده DNS (NRPT)",
        "Remove NRPT DNS policy overrides",
        failed == 0,
        &format!("Removed {removed} NRPT rule(s), failed={failed}."),
    )
}

fn fix_prefer_ipv4() -> FixStepOutcome {
    let key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
    let mut backup = load_backup();
    backup.ipv6_saved = true;
    backup.ipv6_disabled_components = reg_query_dword(key, "DisabledComponents");
    save_backup(&backup);
    let (ok, out) = run_hidden("reg.exe", &["add", key, "/v", "DisabledComponents", "/t", "REG_DWORD", "/d", "32", "/f"]);
    step_outcome(
        "دادن اولویت به IPv4 (جلوگیری از تأخیر IPv6)",
        "Prefer IPv4 over IPv6 (0x20)",
        ok,
        out.trim(),
    )
}

fn fix_reset_low_mtu() -> FixStepOutcome {
    let (_, mtu_out) = run_hidden("netsh.exe", &["interface", "ipv4", "show", "subinterfaces"]);
    for line in mtu_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[1] == "1" {
            let iface = cols[4..].join(" ");
            let low = iface.to_lowercase();
            if low.contains("loopback") || VIRTUAL_KEYWORDS.iter().any(|k| low.contains(k)) {
                continue;
            }
            if let Ok(m) = cols[0].parse::<u32>() {
                if m < 1280 {
                    let mut backup = load_backup();
                    if backup.mtu_saved.is_none() {
                        backup.mtu_saved = Some((iface.clone(), m));
                        save_backup(&backup);
                    }
                    let (ok, out) = run_hidden(
                        "netsh.exe",
                        &["interface", "ipv4", "set", "subinterface", &iface, "mtu=1492", "store=persistent"],
                    );
                    return step_outcome(
                        "اصلاح MTU پایین به 1492",
                        "Reset low MTU to 1492",
                        ok,
                        out.trim(),
                    );
                }
            }
        }
    }
    step_outcome("بررسی MTU", "Check MTU", true, "No low MTU interface found.")
}

fn step_outcome(fa: &str, en: &str, ok: bool, detail: &str) -> FixStepOutcome {
    let d: String = if detail.is_empty() {
        if ok { "OK".into() } else { "Failed".into() }
    } else {
        detail.chars().take(240).collect()
    };
    FixStepOutcome {
        label: LocalizedText::new(fa, en),
        ok,
        detail: LocalizedText::new(d.clone(), d),
    }
}

fn admin_required_step(fa: &str, en: &str) -> FixStepOutcome {
    FixStepOutcome {
        label: LocalizedText::new(fa, en),
        ok: false,
        detail: LocalizedText::new(
            "نیاز به دسترسی ادمین (Allow) دارد.",
            "Requires Administrator privileges (Allow).",
        ),
    }
}

trait FindingExt {
    fn info(key: &str, fa: &str, en: &str, detail: &str) -> NetFinding;
}

impl FindingExt for NetFinding {
    fn info(key: &str, fa: &str, en: &str, detail: &str) -> NetFinding {
        NetFinding {
            key: key.into(),
            level: NetLevel::Info,
            title: LocalizedText::new(fa, en),
            summary: LocalizedText::new(detail, detail),
            detail: detail.into(),
            fix_id: None,
            fix_requires_admin: false,
        }
    }
}

/// Runs multiple allowlisted network fixes inside a single session (only 1 UAC prompt!).
pub fn apply_network_fixes_batch(fix_ids: &[String]) -> FixReport {
    let now = Utc::now().timestamp_millis();
    let mut all_steps = Vec::new();
    let mut any_admin = false;
    let mut any_reboot = false;
    let mut any_ok = false;

    for id in fix_ids.iter().take(8) {
        let rep = apply_network_fix(id);
        if rep.success {
            any_ok = true;
        }
        if rep.needs_admin {
            any_admin = true;
        }
        if rep.reboot_recommended {
            any_reboot = true;
        }
        all_steps.extend(rep.steps);
    }

    let ok_count = all_steps.iter().filter(|s| s.ok).count();
    let total = all_steps.len().max(1);
    FixReport {
        id: format!("netbatch-{now}"),
        target_key: "net:batch".into(),
        incident_id: "net-batch".into(),
        fixed_at_ms: now,
        success: any_ok && !any_admin,
        needs_admin: any_admin,
        reboot_recommended: any_reboot,
        title: LocalizedText::new(
            "گزارش رفع دسته‌ای ایرادات شبکه",
            "Batch Network Repair Report",
        ),
        problem_summary: LocalizedText::new(
            format!("{} اقدام اصلاحی شبکه در یک مرحله اجرا شد.", fix_ids.len().min(8)),
            format!("Executed {} network repair action(s) in one elevated session.", fix_ids.len().min(8)),
        ),
        actions_summary: LocalizedText::new(
            format!("{ok_count} از {total} گام با موفقیت اجرا شد."),
            format!("{ok_count} of {total} step(s) completed."),
        ),
        verification: if any_admin {
            LocalizedText::new(
                "برخی گام‌ها نیاز به تأیید ادمین (Allow) داشتند.",
                "Some steps require Administrator approval (Allow).",
            )
        } else if ok_count == 0 {
            LocalizedText::new(
                "هیچ‌یک از اقدامات موفق نشد — جزئیات خطا را بالا ببینید.",
                "None of the repair actions succeeded — check step details above.",
            )
        } else if any_reboot {
            LocalizedText::new(
                "اصلاحات انجام شدند. یک‌بار ری‌استارت سیستم توصیه می‌شود.",
                "Repairs completed. A single Windows reboot is recommended.",
            )
        } else {
            LocalizedText::new(
                "تمام اصلاحات انجام شدند و وضعیت اینترنت دوباره بررسی می‌شود.",
                "Repairs completed — internet checks are re-running automatically.",
            )
        },
        steps: all_steps,
    }
}

fn default_physical_adapter() -> Option<String> {
    let (ok, out) = run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface -eq $true -and $_.Virtual -ne $true } | ForEach-Object { @{ name=$_.Name; desc=$_.InterfaceDescription } }) | ConvertTo-Json -Compress",
        ],
    );
    if !ok || out.trim().is_empty() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(out.trim()).ok()?;
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        other => vec![other],
    };
    for a in items {
        let name = a["name"].as_str().unwrap_or("").trim();
        let desc = a["desc"].as_str().unwrap_or("");
        let low = format!("{name} {desc}").to_lowercase();
        if !name.is_empty() && !VIRTUAL_KEYWORDS.iter().any(|k| low.contains(k)) {
            return Some(name.to_string());
        }
    }
    None
}

fn probe_adapters_and_gateway() -> (Vec<NetFinding>, Option<String>, Option<String>, Vec<String>) {
    let (ok, out) = run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1; $ads = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { @{ name=$_.Name; desc=$_.InterfaceDescription; speed=$_.LinkSpeed; idx=$_.ifIndex } }); @{ gw=if($r){$r.NextHop}else{''}; gwIdx=if($r){$r.InterfaceIndex}else{-1}; adapters=$ads } | ConvertTo-Json -Compress -Depth 4",
        ],
    );
    if !ok || out.trim().is_empty() {
        return (
            vec![NetFinding::info("adapters", "کارت‌های شبکه", "Network Adapters", "Could not query adapters.")],
            None,
            None,
            Vec::new(),
        );
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(out.trim()) else {
        return (
            vec![NetFinding::info("adapters", "کارت‌های شبکه", "Network Adapters", "Adapter parse failed.")],
            None,
            None,
            Vec::new(),
        );
    };

    let gw = val["gw"].as_str().filter(|s| !s.is_empty() && *s != "0.0.0.0").map(|s| s.to_string());
    let gw_idx = val["gwIdx"].as_i64().unwrap_or(-1);
    let mut active_adapter = None;
    let mut vpn_adapters = Vec::new();
    let mut up_lines = Vec::new();

    if let Some(arr) = val["adapters"].as_array() {
        for a in arr {
            let name = a["name"].as_str().unwrap_or("");
            let desc = a["desc"].as_str().unwrap_or("");
            let speed = a["speed"].as_str().unwrap_or("");
            let idx = a["idx"].as_i64().unwrap_or(-2);
            if idx == gw_idx {
                active_adapter = Some(name.to_string());
            }
            let combined = format!("{name} {desc}").to_lowercase();
            if VIRTUAL_KEYWORDS.iter().any(|k| combined.contains(k)) {
                vpn_adapters.push(name.to_string());
            }
            up_lines.push(format!("{name} ({desc}) — {speed}"));
        }
    }

    let finding = if up_lines.is_empty() {
        NetFinding {
            key: "adapters".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("کارت شبکه فعالی متصل نیست", "No Active Network Adapter"),
            summary: LocalizedText::new("هیچ کارت LAN یا Wi-Fi در وضعیت Connected یافت نشد.", "No Ethernet or Wi-Fi adapter is currently Up."),
            detail: "Get-NetAdapter Status=Up returned 0 adapters.".into(),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else if !vpn_adapters.is_empty() {
        NetFinding {
            key: "adapters".into(),
            level: NetLevel::Info,
            title: LocalizedText::new(
                format!("آداپتور فعال و {} آداپتور VPN/مجازی", vpn_adapters.len()),
                format!("Active adapter + {} VPN/Virtual adapter(s)", vpn_adapters.len()),
            ),
            summary: LocalizedText::new(
                format!("مسیر اصلی: {} • VPN/مجازی: {}", active_adapter.as_deref().unwrap_or("—"), vpn_adapters.join(", ")),
                format!("Primary: {} • Virtual/VPN: {}", active_adapter.as_deref().unwrap_or("—"), vpn_adapters.join(", ")),
            ),
            detail: up_lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "adapters".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("آداپتورهای شبکه سالم هستند", "Network Adapters Up"),
            summary: LocalizedText::new(
                format!("مسیر اصلی: {}", active_adapter.as_deref().unwrap_or(up_lines[0].as_str())),
                format!("Primary route: {}", active_adapter.as_deref().unwrap_or(up_lines[0].as_str())),
            ),
            detail: up_lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    };

    (vec![finding], gw, active_adapter, vpn_adapters)
}

fn ping_host_ms(host: &str, timeout_ms: u32) -> Option<u32> {
    let t = timeout_ms.to_string();
    let (ok, out) = run_hidden("ping.exe", &["-n", "1", "-w", &t, host]);
    if !ok {
        return None;
    }
    parse_ping_ms(&out)
}

fn parse_ping_ms(out: &str) -> Option<u32> {
    for line in out.lines() {
        let low = line.to_lowercase();
        if low.contains("time<1ms") {
            return Some(1);
        }
        if let Some(pos) = low.find("time=") {
            let rest = &low[pos + 5..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(v) = digits.parse::<u32>() {
                return Some(v.max(1));
            }
        }
    }
    None
}

fn classify_ping_result(ok_count: usize, best: Option<u32>, lines: Vec<String>) -> NetFinding {
    if ok_count == 3 {
        NetFinding {
            key: "ping".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("پینگ اینترنتی (ICMP)", "Internet Ping (ICMP)"),
            summary: LocalizedText::new(
                format!("۳/۳ سرور پاسخ دادند (بهترین: {}ms)", best.unwrap_or(0)),
                format!("3/3 targets replied (best: {}ms)", best.unwrap_or(0)),
            ),
            detail: lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else if ok_count == 2 {
        // Common behind VPNs / ISPs that filter 4.2.2.4 ICMP — NOT a DNS bug!
        NetFinding {
            key: "ping".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("پینگ اینترنتی (ICMP)", "Internet Ping (ICMP)"),
            summary: LocalizedText::new(
                format!("۲/۳ سرور اصلی پاسخ دادند (بهترین: {}ms) — یک سرور ICMP را بسته.", best.unwrap_or(0)),
                format!("2/3 primary targets replied (best: {}ms) — one server filtered ICMP.", best.unwrap_or(0)),
            ),
            detail: lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else if ok_count == 1 {
        NetFinding {
            key: "ping".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("پاسخ محدود پینگ اینترنتی", "Limited ICMP Ping Reachability"),
            summary: LocalizedText::new(
                format!("فقط ۱/۳ سرور پاسخ داد (بهترین: {}ms).", best.unwrap_or(0)),
                format!("Only 1/3 servers replied (best: {}ms).", best.unwrap_or(0)),
            ),
            detail: lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "ping".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("پینگ اینترنتی قطع است", "ICMP Ping Failed"),
            summary: LocalizedText::new(
                "هیچ‌کدام از سرورهای 1.1.1.1 / 8.8.8.8 / 4.2.2.4 پاسخ ندادند.",
                "None of 1.1.1.1 / 8.8.8.8 / 4.2.2.4 responded to ICMP.",
            ),
            detail: lines.join("\n"),
            fix_id: Some("reset-stack".into()),
            fix_requires_admin: true,
        }
    }
}

fn probe_pings() -> (NetFinding, Option<u32>) {
    let targets = ["1.1.1.1", "8.8.8.8", "4.2.2.4"];
    let mut lines = Vec::new();
    let mut best: Option<u32> = None;
    let mut ok_count = 0usize;

    for t in targets {
        match ping_host_ms(t, 1200) {
            Some(ms) => {
                ok_count += 1;
                best = Some(best.map_or(ms, |b| b.min(ms)));
                lines.push(format!("{t}: {ms} ms"));
            }
            None => lines.push(format!("{t}: timeout")),
        }
    }
    (classify_ping_result(ok_count, best, lines), best)
}

fn tcp_connect_ms(addr_str: &str, timeout_ms: u64) -> Option<u32> {
    let addr: SocketAddr = addr_str.parse().ok()?;
    let t0 = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).ok()?;
    Some(t0.elapsed().as_millis().max(1) as u32)
}

fn probe_tcp_443() -> (NetFinding, Option<u32>) {
    let targets = ["1.1.1.1:443", "8.8.8.8:443"];
    let mut lines = Vec::new();
    let mut best: Option<u32> = None;
    let mut ok_count = 0usize;

    for t in targets {
        match tcp_connect_ms(t, 1600) {
            Some(ms) => {
                ok_count += 1;
                best = Some(best.map_or(ms, |b| b.min(ms)));
                lines.push(format!("{t}: open ({ms} ms)"));
            }
            None => lines.push(format!("{t}: timeout/blocked")),
        }
    }
    let finding = if ok_count == targets.len() {
        NetFinding {
            key: "tcp".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("اتصال مستقیم TCP 443", "Direct TCP 443"),
            summary: LocalizedText::new(format!("پورت وب رمزنگاری‌شده باز است ({}ms).", best.unwrap_or(0)), format!("HTTPS port 443 reachable directly ({}ms).", best.unwrap_or(0))),
            detail: lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else if ok_count > 0 {
        NetFinding {
            key: "tcp".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("اتصال محدود TCP 443", "Partial TCP 443 Access"),
            summary: LocalizedText::new("فقط بخشی از آی‌پی‌های تست روی پورت 443 در دسترس هستند.", "Only one of the test IPs accepted TCP 443."),
            detail: lines.join("\n"),
            fix_id: Some("flush-dns".into()),
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "tcp".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("پورت 443 (TCP) مسدود یا قطع است", "TCP 443 Blocked or Offline"),
            summary: LocalizedText::new("اتصال مستقیم به 1.1.1.1:443 و 8.8.8.8:443 برقرار نشد.", "Could not reach 1.1.1.1:443 or 8.8.8.8:443."),
            detail: lines.join("\n"),
            fix_id: Some("reset-stack".into()),
            fix_requires_admin: true,
        }
    };
    (finding, best)
}

fn is_bogus_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Classic Iranian sinkhole / hijacked block pages (10.10.34.x) or loopback/unspecified
    o == [0, 0, 0, 0] || o[0] == 127 || (o[0] == 10 && o[1] == 10 && o[2] == 34)
}

fn is_bogus_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_bogus_ipv4(v4),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

fn resolve_system_any(host: &str) -> Option<IpAddr> {
    let addrs = (host, 443).to_socket_addrs().ok()?;
    let mut fallback_v6: Option<IpAddr> = None;
    for a in addrs {
        let ip = a.ip();
        if is_bogus_ip(ip) {
            continue;
        }
        if matches!(ip, IpAddr::V4(_)) {
            return Some(ip);
        }
        if fallback_v6.is_none() {
            fallback_v6 = Some(ip);
        }
    }
    fallback_v6
}

fn resolve_first_healthy_domain(domains: &[&str]) -> Option<(String, IpAddr)> {
    for &d in domains {
        if let Some(ip) = resolve_system_any(d) {
            return Some((d.to_string(), ip));
        }
    }
    None
}

pub(crate) fn query_udp_dns_a_timed(
    server: &str,
    domain: &str,
    timeout_ms: u64,
) -> Result<(Vec<Ipv4Addr>, u32), String> {
    let srv_ip: Ipv4Addr = server.trim().parse().map_err(|e: std::net::AddrParseError| e.to_string())?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_millis(timeout_ms)))
        .map_err(|e| e.to_string())?;
    let nanos = Utc::now().timestamp_subsec_nanos();
    let txid = [(nanos >> 8) as u8 ^ 0xA5, nanos as u8 ^ 0x5A];
    let mut pkt = vec![txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label".into());
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    let target = SocketAddr::new(IpAddr::V4(srv_ip), 53);
    sock.connect(target).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    sock.send(&pkt).map_err(|e| e.to_string())?;

    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
    let ms = t0.elapsed().as_millis().max(1) as u32;
    if n < 12 || buf[0] != txid[0] || buf[1] != txid[1] {
        return Err("DNS TXID mismatch".into());
    }
    let ips = parse_dns_a_records(&buf[..n])?;
    Ok((ips, ms))
}

fn parse_dns_a_records(buf: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    if buf.len() < 12 {
        return Err("DNS reply too short".into());
    }
    if buf[2] & 0x80 == 0 {
        return Err("not a DNS response".into());
    }
    let rcode = buf[3] & 0x0F;
    if rcode != 0 {
        return Err(format!("DNS RCODE={rcode}"));
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        pos = pos.checked_add(4).ok_or("overflow")?;
        if pos > buf.len() {
            return Err("truncated DNS question".into());
        }
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        if pos >= buf.len() {
            break;
        }
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]));
        }
        pos += rdlen;
    }
    Ok(ips)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut steps = 0;
    while pos < buf.len() && steps < 64 {
        steps += 1;
        let len = buf[pos] as usize;
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err("truncated DNS pointer".into());
            }
            return Ok(pos + 2);
        }
        if len & 0xC0 != 0 {
            return Err("invalid DNS label flags".into());
        }
        let next = pos.checked_add(1 + len).ok_or("overflow")?;
        if next > buf.len() {
            return Err("truncated DNS label".into());
        }
        pos = next;
    }
    Err("invalid DNS name".into())
}

fn probe_dns_compare() -> Vec<NetFinding> {
    let check_domains = [
        "www.google.com",
        "google.com",
        "www.microsoft.com",
        "digikala.com",
        "www.aparat.com",
    ];
    let mut resolved_ok: Vec<String> = Vec::new();
    let mut sinkholed: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();

    for domain in check_domains {
        let ips: Vec<IpAddr> = (domain, 443)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
            .unwrap_or_default();
        if ips.is_empty() {
            failed.push(format!("{domain}: no answer"));
        } else if ips.iter().any(|ip| is_bogus_ip(*ip)) {
            sinkholed.push(format!("{domain} → {}", ips[0]));
        } else {
            let best = ips
                .iter()
                .copied()
                .find(|ip| matches!(ip, IpAddr::V4(_)))
                .unwrap_or(ips[0]);
            resolved_ok.push(format!("{domain} → {best}"));
        }
    }

    // One brief retry when DNS is switching right after disconnecting a VPN.
    if resolved_ok.is_empty() {
        std::thread::sleep(Duration::from_millis(300));
        for domain in ["google.com", "www.microsoft.com", "digikala.com"] {
            if let Some(ip) = resolve_system_any(domain) {
                resolved_ok.push(format!("{domain} → {ip} (retry)"));
            }
        }
    }

    // Parallel UDP 53 probes: Global (Cloudflare, Google) + Iran DCI/Mokhaberat + Shecan!
    let (udp_cf, udp_gg, udp_mok1, udp_mok2, udp_shecan) = std::thread::scope(|s| {
        let h_cf = s.spawn(|| query_udp_dns_a_timed("1.1.1.1", "www.google.com", 1600));
        let h_gg = s.spawn(|| query_udp_dns_a_timed("8.8.8.8", "www.google.com", 1600));
        let h_m1 = s.spawn(|| query_udp_dns_a_timed("217.218.127.127", "digikala.com", 1600));
        let h_m2 = s.spawn(|| query_udp_dns_a_timed("217.218.155.155", "digikala.com", 1600));
        let h_sh = s.spawn(|| query_udp_dns_a_timed("178.22.122.100", "www.google.com", 1600));
        (
            h_cf.join().unwrap_or_else(|_| Err("join".into())),
            h_gg.join().unwrap_or_else(|_| Err("join".into())),
            h_m1.join().unwrap_or_else(|_| Err("join".into())),
            h_m2.join().unwrap_or_else(|_| Err("join".into())),
            h_sh.join().unwrap_or_else(|_| Err("join".into())),
        )
    });

    let sys_finding = if !resolved_ok.is_empty() {
        NetFinding {
            key: "dns-system".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("DNS سیستم سالم است", "System DNS Resolution"),
            summary: LocalizedText::new(
                resolved_ok[0].clone(),
                resolved_ok[0].clone(),
            ),
            detail: [resolved_ok, sinkholed, failed].concat().join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else if !sinkholed.is_empty() {
        NetFinding {
            key: "dns-system".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("مسمومیت / هدایت مشکوک DNS سیستم (10.10.34.x)", "Suspicious / Sinkholed System DNS"),
            summary: LocalizedText::new(
                format!("دامنه‌های تست به آی‌پی فیلتر هدایت شدند ({}). فعال‌سازی DoH کلودفلر یا شکن پیشنهاد می‌شود.", sinkholed[0]),
                format!("Test domains resolved to filtered/sinkhole IP ({}). Try DoH or Shecan.", sinkholed[0]),
            ),
            detail: [sinkholed, failed].concat().join("\n"),
            fix_id: Some("set-doh:cloudflare".into()),
            fix_requires_admin: true,
        }
    } else {
        NetFinding {
            key: "dns-system".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("DNS سیستم نام سایت‌ها را باز نمی‌کند", "System DNS Failed"),
            summary: LocalizedText::new(
                "هیچ‌کدام از دامنه‌های تست (داخلی و خارجی) توسط DNS ویندوز پیدا نشدند.",
                "Windows failed to resolve all domestic and global test domains.",
            ),
            detail: failed.join("\n"),
            fix_id: Some("fix-dns-smart".into()),
            fix_requires_admin: true,
        }
    };

    let mut udp_lines = Vec::new();
    let mut global_udp_ok = 0usize;
    let mut iran_udp_ok = 0usize;
    let mut poisoned_any = false;

    for (label, is_global, res) in [
        ("1.1.1.1 (Cloudflare)", true, udp_cf),
        ("8.8.8.8 (Google)", true, udp_gg),
        ("178.22.122.100 (Shecan)", true, udp_shecan),
        ("217.218.127.127 (مخابرات/DCI)", false, udp_mok1),
        ("217.218.155.155 (مخابرات/DCI-2)", false, udp_mok2),
    ] {
        match res {
            Ok((ips, ms)) if !ips.is_empty() && !is_bogus_ipv4(ips[0]) => {
                if is_global {
                    global_udp_ok += 1;
                } else {
                    iran_udp_ok += 1;
                }
                udp_lines.push(format!("{label}: {} ({ms}ms)", ips[0]));
            }
            Ok((ips, ms)) if !ips.is_empty() => {
                poisoned_any = true;
                udp_lines.push(format!("{label}: POISONED/sinkhole ({}, {ms}ms)", ips[0]));
            }
            Ok((_, ms)) => udp_lines.push(format!("{label}: empty answer ({ms}ms)")),
            Err(e) => udp_lines.push(format!("{label}: {e}")),
        }
    }

    let udp_finding = if poisoned_any {
        NetFinding {
            key: "dns-udp".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("مسمومیت DNS روی پورت 53 (10.10.34.x)", "DNS Poisoning Detected (UDP 53)"),
            summary: LocalizedText::new(
                "برخی سرورها آدرس فیلتر 10.10.34.x برگرداندند — فعال‌سازی DoH (رمزنگاری DNS) راه‌حل ایمن است.",
                "Plain UDP 53 returned sinkhole IP 10.10.34.x — enable encrypted DoH.",
            ),
            detail: udp_lines.join("\n"),
            fix_id: Some("set-doh:cloudflare".into()),
            fix_requires_admin: true,
        }
    } else if global_udp_ok >= 2 {
        NetFinding {
            key: "dns-udp".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("DNS مستقیم ایران و بین‌الملل (UDP 53)", "Direct DNS (Iran & Global UDP 53)"),
            summary: LocalizedText::new(
                format!("سرورهای خارجی ({global_udp_ok}/3) و داخلی مخابرات ({iran_udp_ok}/2) سالم پاسخ دادند."),
                format!("Global ({global_udp_ok}/3) and Iran DCI ({iran_udp_ok}/2) DNS resolvers replied cleanly."),
            ),
            detail: udp_lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else if global_udp_ok == 0 && iran_udp_ok > 0 {
        NetFinding {
            key: "dns-udp".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new(
                "DNS خارجی بسته است؛ مخابرات (217.218.127.127) پاسخ داد",
                "Global UDP 53 Blocked — Iran DCI Replied",
            ),
            summary: LocalizedText::new(
                "درخواست مستقیم به 1.1.1.1/8.8.8.8/شکن بی‌پاسخ ماند اما سرور مخابرات (217.218.127.127) سالم است.",
                "Global UDP 53 timed out while Iran Mokhaberat/DCI (217.218.127.127) answered.",
            ),
            detail: udp_lines.join("\n"),
            fix_id: Some("set-dns:mokhaberat".into()),
            fix_requires_admin: true,
        }
    } else if global_udp_ok == 1 {
        NetFinding {
            key: "dns-udp".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("پاسخ جزئی DNS مستقیم", "Partial Direct UDP DNS"),
            summary: LocalizedText::new(
                "بخشی از DNSهای تست پاسخ ندادند — می‌توانید سریع‌ترین DNS سالم را انتخاب کنید.",
                "Some UDP DNS servers timed out — auto-pick fastest healthy DNS.",
            ),
            detail: udp_lines.join("\n"),
            fix_id: Some("fix-dns-smart".into()),
            fix_requires_admin: true,
        }
    } else {
        NetFinding {
            key: "dns-udp".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("دسترسی مستقیم UDP 53 مسدود است", "Direct UDP 53 Blocked/Filtered"),
            summary: LocalizedText::new(
                "پاسخ مستقیم از سرورهای خارجی و مخابرات (217.218.127.127) دریافت نشد.",
                "Direct UDP DNS queries timed out across global and Iran DCI servers.",
            ),
            detail: udp_lines.join("\n"),
            fix_id: Some("flush-dns".into()),
            fix_requires_admin: false,
        }
    };

    vec![sys_finding, udp_finding]
}

fn hosts_line_blocks_web(line: &str) -> bool {
    let mut cols = line.split_whitespace();
    let Some(ip) = cols.next() else { return false; };
    let is_block_ip = ip == "0.0.0.0"
        || ip == "::"
        || ip == "::1"
        || ip.starts_with("127.")
        || ip.starts_with("10.10.34.");
    if !is_block_ip {
        return false;
    }
    let rest: String = cols.collect::<Vec<_>>().join(" ").to_lowercase();
    (rest.contains("google.")
        || rest.contains("microsoft.")
        || rest.contains("cloudflare.")
        || rest.contains("msftconnecttest")
        || rest.contains("msftncsi"))
        && !rest.contains("localhost")
}

fn probe_hosts() -> NetFinding {
    let hp = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    let Ok(txt) = std::fs::read_to_string(&hp) else {
        return NetFinding::info("hosts", "فایل Hosts", "Hosts File", "Could not read hosts file.");
    };
    let active: Vec<&str> = txt
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let blocked: Vec<&str> = active.iter().copied().filter(|l| hosts_line_blocks_web(l)).collect();
    if !blocked.is_empty() {
        NetFinding {
            key: "hosts".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("فایل Hosts سایت‌های اصلی را مسدود کرده", "Hosts File Blocks Core Domains"),
            summary: LocalizedText::new(format!("{} خط مسدودکننده پیدا شد.", blocked.len()), format!("Found {} blocking entry(ies) in hosts.", blocked.len())),
            detail: blocked.join("\n"),
            fix_id: Some("clean-hosts".into()),
            fix_requires_admin: true,
        }
    } else if !active.is_empty() {
        NetFinding {
            key: "hosts".into(),
            level: NetLevel::Info,
            title: LocalizedText::new("فایل Hosts دارای ورودی سفارشی", "Custom Hosts Entries"),
            summary: LocalizedText::new(format!("{} خط فعال (بدون مسدودسازی سایت‌های تست).", active.len()), format!("{} active entry(ies) (none block test domains).", active.len())),
            detail: active.into_iter().take(15).collect::<Vec<_>>().join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "hosts".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("فایل Hosts سالم و خالی است", "Hosts File Clean"),
            summary: LocalizedText::new("هیچ مسدودسازی دستی وجود ندارد.", "No custom overrides detected."),
            detail: "Clean default hosts file.".into(),
            fix_id: None,
            fix_requires_admin: false,
        }
    }
}

fn probe_nrpt() -> NetFinding {
    let (_, o1) = run_hidden("reg.exe", &["query", r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"]);
    let (_, o2) = run_hidden("reg.exe", &["query", r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig"]);
    let rules = o1.lines().chain(o2.lines()).filter(|l| l.contains("DnsPolicyConfig\\")).count();
    if rules > 0 {
        NetFinding {
            key: "nrpt".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("قوانین NRPT روی DNS فعال هستند", "Active DNS NRPT Policies"),
            summary: LocalizedText::new(format!("{rules} سیاست مسیر‌دهی DNS پیدا شد (معمولاً VPN/شرکتی)."), format!("{rules} NRPT DNS policy rule(s) active.")),
            detail: format!("{o1}\n{o2}").chars().take(400).collect(),
            fix_id: Some("remove-nrpt".into()),
            fix_requires_admin: true,
        }
    } else {
        NetFinding {
            key: "nrpt".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("سیاست‌های NRPT (DNS)", "NRPT DNS Policies"),
            summary: LocalizedText::new("هیچ سیاست مسدودکننده‌ای تعریف نشده است.", "No NRPT overrides configured."),
            detail: "No entries in DnsPolicyConfig.".into(),
            fix_id: None,
            fix_requires_admin: false,
        }
    }
}

fn probe_services() -> Vec<NetFinding> {
    let svcs = [
        ("Dnscache", "svc-dns", "سرویس DNS Client", "DNS Client (Dnscache)", true),
        ("NlaSvc", "svc-nla", "سرویس تشخیص شبکه (NLA)", "Network Location Awareness (NlaSvc)", false),
        ("BFE", "svc-bfe", "موتور فیلتر پایه (BFE)", "Base Filtering Engine (BFE)", true),
        ("Dhcp", "svc-dhcp", "سرویس DHCP Client", "DHCP Client", true),
    ];
    let mut out = Vec::new();
    for (svc, key, fa, en, essential) in svcs {
        let tier_fa = if essential { "حیاتی" } else { "دستی / عادی در ویندوز ۱۱" };
        let tier_en = if essential { "Essential" } else { "Manual / Normal on Win11" };
        let (_, txt) = run_hidden("sc.exe", &["query", svc]);
        let running = txt.to_uppercase().contains("RUNNING");
        if running {
            out.push(NetFinding {
                key: key.into(),
                level: NetLevel::Ok,
                title: LocalizedText::new(format!("{fa} [{tier_fa}]"), format!("{en} [{tier_en}]")),
                summary: LocalizedText::new("فعال و در حال اجرا", "Running"),
                detail: format!("{svc}: RUNNING ({tier_en})"),
                fix_id: None,
                fix_requires_admin: false,
            });
            continue;
        }
        let (_, qc_txt) = run_hidden("sc.exe", &["qc", svc]);
        let is_manual = qc_txt.to_uppercase().contains("DEMAND_START");
        if is_manual && svc == "NlaSvc" {
            out.push(NetFinding {
                key: key.into(),
                level: NetLevel::Info,
                title: LocalizedText::new(format!("{fa} [{tier_fa}]"), format!("{en} [{tier_en}]")),
                summary: LocalizedText::new(
                    "در حالت دستی (Manual) ویندوز ۱۱ است و فقط در صورت نیاز اجرا می‌شود — عادی است.",
                    "Configured as Manual (trigger-started) by Windows 11 — normal.",
                ),
                detail: format!("{svc}: STOPPED (DEMAND_START)\n{}", qc_txt.chars().take(180).collect::<String>()),
                fix_id: None,
                fix_requires_admin: false,
            });
        } else {
            out.push(NetFinding {
                key: key.into(),
                level: NetLevel::Error,
                title: LocalizedText::new(format!("{fa} [{tier_fa}]"), format!("{en} [{tier_en}]")),
                summary: LocalizedText::new("سرویس متوقف است!", "Service is stopped!"),
                detail: txt.chars().take(240).collect(),
                fix_id: Some(format!("start-service:{svc}")),
                fix_requires_admin: true,
            });
        }
    }
    out
}

fn find_apipa_in_ipconfig(txt: &str) -> Option<String> {
    for line in txt.lines() {
        let low = line.to_lowercase();
        if (low.contains("ipv4") || low.contains("autoconfiguration ipv4")) && low.contains("169.254.") {
            if let Some((_, rhs)) = line.split_once(':') {
                let ip = rhs.trim().trim_end_matches("(Preferred)").trim();
                if ip.starts_with("169.254.") {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

/// Detects active adapters stuck on a link-local APIPA address (`169.254.x.x`, DHCP failure).
fn probe_apipa() -> NetFinding {
    let (ok, out) = run_hidden("ipconfig.exe", &[]);
    if !ok {
        return NetFinding::info("apipa", "آدرس DHCP / APIPA", "DHCP / APIPA", "Could not read ipconfig.");
    }
    if let Some(ip) = find_apipa_in_ipconfig(&out) {
        NetFinding {
            key: "apipa".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("خطای گرفتن IP از مودم (APIPA 169.254)", "DHCP Failed — APIPA 169.254 Address"),
            summary: LocalizedText::new(
                format!("کارت شبکه آدرس اضطراری {ip} گرفته؛ یعنی مودم/روتر IP نداده است."),
                format!("Adapter fell back to link-local {ip} because DHCP did not assign an IP."),
            ),
            detail: format!("Found APIPA IPv4: {ip}. Use ipconfig /release & /renew."),
            fix_id: Some("renew-dhcp".into()),
            fix_requires_admin: true,
        }
    } else {
        NetFinding {
            key: "apipa".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("دریافت IP از مودم (DHCP)", "DHCP Address Assignment"),
            summary: LocalizedText::new("هیچ کارت شبکه‌ای روی آدرس خطای 169.254 نیست.", "No adapter stuck on APIPA 169.254.x.x."),
            detail: "Clean DHCP state.".into(),
            fix_id: None,
            fix_requires_admin: false,
        }
    }
}

/// Runs a fast, allowlisted traceroute (`tracert -d -h 10 -w 800`) to pinpoint where packets drop.
pub fn run_quick_tracert(target: &str) -> TracertReport {
    let safe = match target.trim() {
        "1.1.1.1" | "8.8.8.8" | "217.218.127.127" | "google.com" | "digikala.com" => target.trim(),
        _ => "1.1.1.1",
    };
    let (ok, out) = run_hidden("tracert.exe", &["-d", "-h", "10", "-w", "800", safe]);
    let hops: Vec<String> = out
        .lines()
        .map(|l| l.trim())
        .filter(|l| {
            let first = l.split_whitespace().next().unwrap_or("");
            first.chars().all(|c| c.is_ascii_digit()) && !first.is_empty()
        })
        .map(|l| l.to_string())
        .collect();
    let reached = out.to_lowercase().contains("trace complete");
    let timeout_hops = hops.iter().filter(|h| h.contains("Request timed out")).count();
    let summary = if reached {
        LocalizedText::new(
            format!("مسیر تا {safe} در {} گام (Hop) کامل شد.", hops.len()),
            format!("Route to {safe} completed in {} hop(s).", hops.len()),
        )
    } else if !hops.is_empty() && hops.len() <= 2 && timeout_hops >= hops.len() {
        LocalizedText::new(
            "بسته‌ها در همان گام اول (مودم/روتر محلی) متوقف شدند.",
            "Packets stopped at the first hop (local router/gateway).",
        )
    } else {
        LocalizedText::new(
            format!("مسیر تا {safe} پس از {} گام به انتها نرسید (ممکن است فایروال یا ISP وسط راه ICMP را بسته باشد).", hops.len()),
            format!("Trace to {safe} stopped after {} hop(s) (mid-path ICMP may be filtered).", hops.len()),
        )
    };
    TracertReport {
        target: safe.to_string(),
        ok: ok && !hops.is_empty(),
        hops,
        summary,
    }
}

fn reg_query_dword(key: &str, value: &str) -> Option<u32> {
    let (ok, out) = run_hidden("reg.exe", &["query", key, "/v", value]);
    if !ok {
        return None;
    }
    for line in out.lines() {
        if line.contains("REG_DWORD") {
            let tok = line.split_whitespace().last()?;
            return u32::from_str_radix(tok.trim_start_matches("0x"), 16).ok();
        }
    }
    None
}

fn reg_query_sz(key: &str, value: &str) -> Option<String> {
    let (ok, out) = run_hidden("reg.exe", &["query", key, "/v", value]);
    if !ok {
        return None;
    }
    for line in out.lines() {
        if let Some((_, rest)) = line.split_once("REG_SZ") {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn is_local_proxy_alive(proxy_str: &str) -> Option<bool> {
    let cleaned = proxy_str
        .split(';')
        .next()
        .unwrap_or(proxy_str)
        .trim()
        .trim_start_matches("http=")
        .trim_start_matches("https=")
        .trim_start_matches("socks=")
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_start_matches("socks5://");
    if !(cleaned.starts_with("127.") || cleaned.to_lowercase().starts_with("localhost")) {
        return None;
    }
    let addr = cleaned.replace("localhost", "127.0.0.1");
    Some(tcp_connect_ms(&addr, 600).is_some())
}

fn probe_proxies() -> Vec<NetFinding> {
    let mut out = Vec::new();
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let en = reg_query_dword(key, "ProxyEnable").unwrap_or(0);
    let srv = reg_query_sz(key, "ProxyServer");
    let pac = reg_query_sz(key, "AutoConfigURL");

    if en == 1 {
        let s = srv.clone().unwrap_or_default();
        let alive = is_local_proxy_alive(&s);
        let (lvl, msg_fa, msg_en) = match alive {
            Some(false) => (
                NetLevel::Error,
                format!("پروکسی محلی فعال است اما پورت {s} خاموش است (مانع اینترنت!)."),
                format!("System proxy enabled, but local port {s} is CLOSED (blocks web!)."),
            ),
            Some(true) => (
                NetLevel::Info,
                format!("پروکسی محلی {s} فعال و پاسخ‌گو است."),
                format!("Local proxy {s} is active and listening."),
            ),
            None => (
                NetLevel::Warning,
                format!("پروکسی سیستم روی {s} فعال است."),
                format!("System proxy configured to {s}."),
            ),
        };
        out.push(NetFinding {
            key: "proxy-inet".into(),
            level: lvl,
            title: LocalizedText::new("پروکسی سیستم (WinINET / مرورگرها)", "System Proxy (WinINET)"),
            summary: LocalizedText::new(msg_fa, msg_en),
            detail: format!("ProxyEnable=1 ProxyServer={s} AutoConfigURL={}", pac.as_deref().unwrap_or("—")),
            fix_id: if lvl == NetLevel::Error || lvl == NetLevel::Warning { Some("clear-wininet".into()) } else { None },
            fix_requires_admin: false,
        });
    } else if let Some(p) = pac {
        out.push(NetFinding {
            key: "proxy-inet".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("تنظیم PAC / AutoConfigURL فعال است", "PAC AutoConfig Proxy Set"),
            summary: LocalizedText::new(format!("آدرس اسکریپت پروکسی: {p}"), format!("AutoConfigURL set to {p}")),
            detail: p,
            fix_id: Some("clear-wininet".into()),
            fix_requires_admin: false,
        });
    } else {
        out.push(NetFinding {
            key: "proxy-inet".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("پروکسی سیستم (WinINET)", "System Proxy (WinINET)"),
            summary: LocalizedText::new("خاموش — اتصال مستقیم", "Off — Direct connection"),
            detail: "ProxyEnable=0".into(),
            fix_id: None,
            fix_requires_admin: false,
        });
    }

    // WinHTTP
    let (_, wh) = run_hidden("netsh.exe", &["winhttp", "show", "proxy"]);
    let wh_direct = wh.to_lowercase().contains("direct access");
    out.push(if wh_direct {
        NetFinding {
            key: "proxy-winhttp".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("پروکسی WinHTTP", "WinHTTP Proxy"),
            summary: LocalizedText::new("اتصال مستقیم (Direct access)", "Direct access"),
            detail: wh.trim().to_string(),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "proxy-winhttp".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("پروکسی WinHTTP تنظیم شده", "WinHTTP Proxy Configured"),
            summary: LocalizedText::new("ممکن است آپدیت ویندوز یا برنامه‌های سیستمی را مسدود کند.", "May affect Windows Update or background services."),
            detail: wh.trim().to_string(),
            fix_id: Some("clear-winhttp".into()),
            fix_requires_admin: true,
        }
    });

    // Environment variables
    let mut env_hits = Vec::new();
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                env_hits.push(format!("{var}={val}"));
            }
        }
    }
    out.push(if env_hits.is_empty() {
        NetFinding {
            key: "proxy-env".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("متغیرهای محیطی پروکسی", "Proxy Environment Vars"),
            summary: LocalizedText::new("متغیر پروکسی فعالی یافت نشد.", "No HTTP_PROXY / ALL_PROXY set."),
            detail: "Clean environment.".into(),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "proxy-env".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("متغیر محیطی پروکسی فعال است", "Proxy Env Vars Active"),
            summary: LocalizedText::new(env_hits.join(" • "), env_hits.join(" • ")),
            detail: env_hits.join("\n"),
            fix_id: Some("clear-env".into()),
            fix_requires_admin: false,
        }
    });

    out
}

fn find_firefox_default_profile() -> Option<PathBuf> {
    let appdata = std::env::var("APPDATA").ok()?;
    let ff = PathBuf::from(appdata).join("Mozilla").join("Firefox");
    let ini = std::fs::read_to_string(ff.join("profiles.ini")).ok()?;
    let mut cur_path: Option<String> = None;
    let mut is_rel = true;
    for line in ini.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if let Some(p) = cur_path.take() {
                let candidate = if is_rel { ff.join(p) } else { PathBuf::from(p) };
                if candidate.join("prefs.js").exists() {
                    return Some(candidate);
                }
            }
            is_rel = true;
        } else if let Some(v) = t.strip_prefix("Path=") {
            cur_path = Some(v.to_string());
        } else if let Some(v) = t.strip_prefix("IsRelative=") {
            is_rel = v.trim() != "0";
        }
    }
    if let Some(p) = cur_path {
        let candidate = if is_rel { ff.join(p) } else { PathBuf::from(p) };
        if candidate.join("prefs.js").exists() {
            return Some(candidate);
        }
    }
    None
}

fn probe_firefox_proxy() -> NetFinding {
    let Some(dir) = find_firefox_default_profile() else {
        return NetFinding::info("firefox", "پروکسی فایرفاکس", "Firefox Proxy", "Firefox profile not installed.");
    };
    let prefs = std::fs::read_to_string(dir.join("prefs.js")).unwrap_or_default();
    let user_js = std::fs::read_to_string(dir.join("user.js")).unwrap_or_default();
    let combined = format!("{prefs}\n{user_js}");
    if combined.contains("user_pref(\"network.proxy.type\", 1)") {
        NetFinding {
            key: "firefox".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("فایرفاکس روی پروکسی دستی است", "Firefox Uses Manual Proxy"),
            summary: LocalizedText::new("ممکن است فقط در فایرفاکس سایت‌ها باز نشوند.", "Manual proxy active inside Firefox profile."),
            detail: format!("Profile: {}", dir.to_string_lossy()),
            fix_id: Some("fix-firefox".into()),
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "firefox".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("پروکسی فایرفاکس", "Firefox Proxy"),
            summary: LocalizedText::new("روی حالت مستقیم یا سیستم است.", "Direct or system proxy mode."),
            detail: format!("Profile: {}", dir.to_string_lossy()),
            fix_id: None,
            fix_requires_admin: false,
        }
    }
}

fn probe_http_ncsi() -> (NetFinding, bool) {
    let ncsi_reg = reg_query_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet",
        "EnableActiveProbing",
    );
    let mut ok_http = false;
    let mut detail = String::new();
    if let Ok(mut addrs) = ("www.msftconnecttest.com", 80).to_socket_addrs() {
        if let Some(addr) = addrs.next() {
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(2200)) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(2200)));
                let req = "GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: close\r\n\r\n";
                if stream.write_all(req.as_bytes()).is_ok() {
                    let mut buf = String::new();
                    let _ = stream.read_to_string(&mut buf);
                    ok_http = buf.contains("Microsoft Connect Test");
                    detail = buf.lines().next().unwrap_or("no reply").to_string();
                }
            }
        }
    }
    if ncsi_reg == Some(0) {
        return (
            NetFinding {
                key: "http-ncsi".into(),
                level: NetLevel::Warning,
                title: LocalizedText::new("بررسی اتصال ویندوز (NCSI) غیرفعال است", "Windows NCSI Active Probing Disabled"),
                summary: LocalizedText::new("ممکن است آیکن شبکه بدون دلیل «No Internet» نشان دهد.", "Windows taskbar may falsely show No Internet."),
                detail: format!("EnableActiveProbing=0 • HTTP test: {ok_http} ({detail})"),
                fix_id: Some("fix-ncsi".into()),
                fix_requires_admin: true,
            },
            ok_http,
        );
    }
    let finding = if ok_http {
        NetFinding {
            key: "http-ncsi".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("تست اتصال HTTP / NCSI", "HTTP / Windows NCSI Test"),
            summary: LocalizedText::new("پاسخ Microsoft Connect Test دریافت شد.", "Microsoft Connect Test succeeded."),
            detail: format!("{detail} (EnableActiveProbing={:?})", ncsi_reg),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "http-ncsi".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("تست HTTP ویندوز پاسخ نگرفت", "HTTP Connect Test Failed"),
            summary: LocalizedText::new("پاسخ www.msftconnecttest.com دریافت نشد.", "Could not verify Microsoft Connect Test over HTTP."),
            detail: if detail.is_empty() { "No HTTP response / timeout".into() } else { detail },
            fix_id: Some("fix-dns-smart".into()),
            fix_requires_admin: true,
        }
    };
    (finding, ok_http)
}

fn probe_https_tls() -> (NetFinding, bool) {
    let global_urls = ["https://www.google.com/", "https://www.microsoft.com/"];
    let domestic_url = "https://digikala.com/";
    let mut lines = Vec::new();
    let mut global_ok = false;
    let mut domestic_ok = false;

    for url in global_urls {
        let (ok, out) = run_hidden(
            "curl.exe",
            &[
                "-sS",
                "-I",
                "-o",
                "NUL",
                "-A",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "-w",
                "%{http_code}|%{time_total}|%{ssl_verify_result}",
                "--connect-timeout",
                "4",
                "--max-time",
                "6",
                url,
            ],
        );
        let parts: Vec<&str> = out.trim().split('|').collect();
        if ok && parts.len() == 3 {
            let code = parts[0].parse::<u16>().unwrap_or(0);
            let secs = parts[1].parse::<f32>().unwrap_or(0.0);
            let ssl_ok = parts[2] == "0";
            if (200..400).contains(&code) && code != 403 && code != 451 && ssl_ok {
                global_ok = true;
            }
            lines.push(format!("{url}: HTTP {code} ({:.0}ms, ssl_verify={})", secs * 1000.0, parts[2]));
        } else {
            lines.push(format!("{url}: failed ({})", out.trim().chars().take(80).collect::<String>()));
        }
    }

    if !global_ok {
        let (ok, out) = run_hidden(
            "curl.exe",
            &[
                "-sS",
                "-I",
                "-o",
                "NUL",
                "-A",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "-w",
                "%{http_code}|%{time_total}|%{ssl_verify_result}",
                "--connect-timeout",
                "4",
                "--max-time",
                "6",
                domestic_url,
            ],
        );
        let parts: Vec<&str> = out.trim().split('|').collect();
        if ok && parts.len() == 3 {
            let code = parts[0].parse::<u16>().unwrap_or(0);
            let secs = parts[1].parse::<f32>().unwrap_or(0.0);
            let ssl_ok = parts[2] == "0";
            if code > 0 && code < 500 && ssl_ok {
                domestic_ok = true;
            }
            lines.push(format!("{domestic_url}: HTTP {code} ({:.0}ms, ssl_verify={})", secs * 1000.0, parts[2]));
        }
    }

    let finding = if global_ok {
        NetFinding {
            key: "tls".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("دسترسی HTTPS و گواهی TLS", "HTTPS & TLS Verification"),
            summary: LocalizedText::new("سایت‌های امن بدون خطای SSL باز می‌شوند.", "Secure HTTPS sites loaded with valid TLS."),
            detail: lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else if domestic_ok {
        NetFinding {
            key: "tls".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("اینترنت داخلی باز است (محدودیت بین‌الملل)", "Domestic HTTPS OK, Global Limited"),
            summary: LocalizedText::new("سایت ایرانی بدون خطای TLS باز شد، اما Google/Microsoft پاسخ ندادند.", "Domestic HTTPS loaded cleanly, yet global sites timed out."),
            detail: lines.join("\n"),
            fix_id: None,
            fix_requires_admin: false,
        }
    } else {
        NetFinding {
            key: "tls".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("خطا در باز شدن سایت‌های HTTPS", "HTTPS / TLS Check Failed"),
            summary: LocalizedText::new("باز کردن Google/Microsoft/Digikala روی HTTPS ناموفق بود.", "Could not complete HTTPS handshake to global or domestic sites."),
            detail: lines.join("\n"),
            fix_id: Some("flush-dns".into()),
            fix_requires_admin: false,
        }
    };
    (finding, global_ok || domestic_ok)
}

fn probe_clock() -> NetFinding {
    let (ok, out) = run_hidden("curl.exe", &["-sI", "--max-time", "5", "http://www.msftconnecttest.com/connecttest.txt"]);
    if ok {
        for line in out.lines() {
            if let Some(rest) = line.strip_prefix("Date:").or_else(|| line.strip_prefix("date:")) {
                if let Ok(remote) = DateTime::parse_from_rfc2822(rest.trim()) {
                    let skew_sec = (Utc::now().timestamp() - remote.timestamp()).abs();
                    return if skew_sec > 180 {
                        NetFinding {
                            key: "clock".into(),
                            level: NetLevel::Error,
                            title: LocalizedText::new("انحراف ساعت سیستم (خطر خطای SSL!)", "System Clock Skew Detected"),
                            summary: LocalizedText::new(
                                format!("ساعت سیستم حدود {} دقیقه با سرور اختلاف دارد.", skew_sec / 60),
                                format!("Clock differs from server by {} min (breaks HTTPS/TLS).", skew_sec / 60),
                            ),
                            detail: format!("Local UTC: {} | Server Date: {}", Utc::now().to_rfc3339(), rest.trim()),
                            fix_id: Some("sync-time".into()),
                            fix_requires_admin: true,
                        }
                    } else {
                        NetFinding {
                            key: "clock".into(),
                            level: NetLevel::Ok,
                            title: LocalizedText::new("ساعت سیستم دقیق است", "System Clock"),
                            summary: LocalizedText::new(format!("اختلاف با سرور: {skew_sec} ثانیه"), format!("Skew vs server: {skew_sec}s")),
                            detail: format!("Server Date: {}", rest.trim()),
                            fix_id: None,
                            fix_requires_admin: false,
                        }
                    };
                }
            }
        }
    }
    NetFinding::info("clock", "ساعت سیستم", "System Clock", "Could not compare clock (offline or blocked HTTP Date header).")
}

fn probe_ipv6_and_mtu() -> Vec<NetFinding> {
    let mut out = Vec::new();
    let dc = reg_query_dword(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", "DisabledComponents");
    out.push(NetFinding {
        key: "ipv6".into(),
        level: NetLevel::Info,
        title: LocalizedText::new("وضعیت IPv6 ویندوز", "Windows IPv6 Preference"),
        summary: match dc {
            Some(0x20) => LocalizedText::new("اولویت با IPv4 تنظیم شده است.", "Prefer IPv4 enabled (0x20)."),
            Some(0xFF) => LocalizedText::new("IPv6 غیرفعال است.", "IPv6 disabled (0xFF)."),
            _ => LocalizedText::new("حالت پیش‌فرض ویندوز", "Default Windows IPv6 policy."),
        },
        detail: format!("DisabledComponents={:?}", dc),
        fix_id: None,
        fix_requires_admin: false,
    });

    let (_, mtu_out) = run_hidden("netsh.exe", &["interface", "ipv4", "show", "subinterfaces"]);
    let mut low_mtu = None;
    for line in mtu_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[1] == "1" {
            let iface = cols[4..].join(" ");
            let low = iface.to_lowercase();
            if low.contains("loopback") || VIRTUAL_KEYWORDS.iter().any(|k| low.contains(k)) {
                continue;
            }
            if let Ok(m) = cols[0].parse::<u32>() {
                if m < 1280 {
                    low_mtu = Some((m, iface));
                }
            }
        }
    }
    out.push(if let Some((m, name)) = low_mtu {
        NetFinding {
            key: "mtu".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("MTU غیرعادی پایین است", "Low Interface MTU"),
            summary: LocalizedText::new(format!("کارت {name} دارای MTU={m} است."), format!("{name} has unusually low MTU={m}.")),
            detail: mtu_out.chars().take(360).collect(),
            fix_id: Some("set-mtu".into()),
            fix_requires_admin: true,
        }
    } else {
        NetFinding {
            key: "mtu".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("اندازه بسته‌ها (MTU)", "Interface MTU"),
            summary: LocalizedText::new("MTU تمام کارت‌های فعال استاندارد است.", "Active interface MTUs look healthy."),
            detail: mtu_out.trim().chars().take(360).collect(),
            fix_id: None,
            fix_requires_admin: false,
        }
    });

    out
}

fn probe_firewall() -> NetFinding {
    let (_, out) = run_hidden("netsh.exe", &["advfirewall", "show", "allprofiles", "firewallpolicy"]);
    let blocks_out = out.to_lowercase().contains("blockoutbound");
    if blocks_out {
        NetFinding {
            key: "firewall".into(),
            level: NetLevel::Warning,
            title: LocalizedText::new("فایروال خروجی را محدود کرده", "Firewall Blocks Default Outbound"),
            summary: LocalizedText::new("سیاست BlockOutbound فعال است و ممکن است برنامه‌ها را قطع کند.", "Default outbound action is BlockOutbound."),
            detail: out.trim().chars().take(300).collect(),
            fix_id: Some("allow-outbound".into()),
            fix_requires_admin: true,
        }
    } else {
        NetFinding {
            key: "firewall".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("فایروال ویندوز", "Windows Firewall Outbound"),
            summary: LocalizedText::new("خروجی پیش‌فرض مجاز است.", "Default outbound traffic is allowed."),
            detail: out.trim().chars().take(300).collect(),
            fix_id: None,
            fix_requires_admin: false,
        }
    }
}

fn probe_tls12_reg() -> NetFinding {
    let key = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";
    let en = reg_query_dword(key, "Enabled");
    let dis = reg_query_dword(key, "DisabledByDefault");
    if en == Some(0) || dis == Some(1) {
        NetFinding {
            key: "tls12".into(),
            level: NetLevel::Error,
            title: LocalizedText::new("TLS 1.2 در رجیستری غیرفعال است", "TLS 1.2 Disabled in Registry"),
            summary: LocalizedText::new("بسیاری از سایت‌ها و برنامه‌ها بدون TLS 1.2 باز نمی‌شوند.", "Modern HTTPS services require TLS 1.2."),
            detail: format!("Enabled={:?} DisabledByDefault={:?}", en, dis),
            fix_id: Some("enable-tls12".into()),
            fix_requires_admin: true,
        }
    } else {
        NetFinding {
            key: "tls12".into(),
            level: NetLevel::Ok,
            title: LocalizedText::new("پروتکل TLS 1.2", "TLS 1.2 Client Protocol"),
            summary: LocalizedText::new("فعال (پیش‌فرض سالم ویندوز).", "Enabled (healthy Windows default)."),
            detail: format!("Enabled={:?} DisabledByDefault={:?}", en, dis),
            fix_id: None,
            fix_requires_admin: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ping_latency_and_bogus_dns() {
        assert_eq!(parse_ping_ms("Reply from 1.1.1.1: bytes=32 time=42ms TTL=56"), Some(42));
        assert_eq!(parse_ping_ms("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64"), Some(1));
        assert_eq!(parse_ping_ms("Request timed out."), None);
        assert!(is_bogus_ipv4(Ipv4Addr::new(10, 10, 34, 35)));
        assert!(is_bogus_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_bogus_ipv4(Ipv4Addr::new(142, 250, 185, 4)));
    }

    #[test]
    fn detects_hosts_web_blocking_only() {
        assert!(hosts_line_blocks_web("0.0.0.0 www.google.com"));
        assert!(!hosts_line_blocks_web("127.0.0.1 localhost"));
        assert!(!hosts_line_blocks_web("127.0.0.1 myapp.local"));
    }

    #[test]
    fn parses_udp_dns_a_record() {
        // Minimal valid DNS reply: header(12) + q("a.com", A, IN) + ans(ptr 0xC00C, A, IN, ttl, 4, 1.2.3.4)
        let pkt: [u8; 39] = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x01, b'a', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
            1, 2, 3, 4,
        ];
        assert_eq!(parse_dns_a_records(&pkt).unwrap(), vec![Ipv4Addr::new(1, 2, 3, 4)]);
    }

    #[test]
    fn flags_admin_requirements_accurately() {
        assert!(fix_requires_admin("flush-dns"));
        assert!(!fix_requires_admin("clear-wininet"));
        assert!(fix_requires_admin("fix-dns-smart"));
        assert!(fix_requires_admin("remove-nrpt"));
        assert!(fix_requires_admin("set-mtu"));
        assert!(fix_requires_admin("allow-outbound"));
    }

    #[test]
    fn classifies_partial_ping_behind_vpn_as_ok() {
        let f = classify_ping_result(2, Some(221), vec!["1.1.1.1: 221 ms".into(), "8.8.8.8: 221 ms".into(), "4.2.2.4: timeout".into()]);
        assert_eq!(f.level, NetLevel::Ok);
        assert_eq!(f.fix_id, None);
    }

    #[test]
    fn parses_ipwho_ipapi_and_ipify_identity() {
        let id1 = parse_ipwho_json(
            r#"{"success":true,"ip":"198.51.100.42","country":"Germany","country_code":"DE","city":"Frankfurt","connection":{"isp":"ExampleNet"}}"#,
        )
        .unwrap();
        assert!(id1.success);
        assert_eq!(id1.ip, "198.51.100.42");
        assert_eq!(id1.country_code, "DE");
        assert_eq!(id1.city, "Frankfurt");
        assert_eq!(id1.isp, "ExampleNet");

        let id2 = parse_ipapi_json(
            r#"{"status":"success","country":"Iran","countryCode":"IR","city":"Tehran","isp":"Shatel","query":"203.0.113.7"}"#,
        )
        .unwrap();
        assert_eq!(id2.ip, "203.0.113.7");
        assert_eq!(id2.country_code, "IR");
        assert_eq!(id2.isp, "Shatel");

        let id3 = parse_ipify_json(r#"{"ip":"192.0.2.9"}"#).unwrap();
        assert_eq!(id3.ip, "192.0.2.9");
        assert!(id3.country.is_empty());
    }

    #[test]
    fn flags_sinkhole_ip_as_blocked() {
        let bad = classify_dns_ips(&[IpAddr::V4(Ipv4Addr::new(10, 10, 34, 36))]);
        assert!(bad.is_none());
        let ok = classify_dns_ips(&[IpAddr::V4(Ipv4Addr::new(142, 250, 185, 78))]);
        assert_eq!(ok, Some(IpAddr::V4(Ipv4Addr::new(142, 250, 185, 78))));
    }

    #[test]
    fn detects_dpi_tls_block_and_block_redirect_honestly() {
        // TCP connected (0.45s), TLS never completed (0.0s), HTTP 000 -> DPI/SNI block!
        let dpi = evaluate_https_probe(
            "youtube.com",
            "YouTube",
            "global",
            "142.251.150.4",
            false,
            "000|0.100|0.450|0.000|6.000|0|142.251.150.4|",
        );
        assert!(!dpi.online);
        assert_eq!(dpi.status, "blocked");
        assert!(dpi.ping_ms.is_none());

        // HTTP 302 redirecting to peyvandha.ir -> block page!
        let redir = evaluate_https_probe(
            "instagram.com",
            "Instagram",
            "global",
            "57.144.4.34",
            true,
            "302|0.050|0.120|0.200|0.250|0|57.144.4.34|http://peyvandha.ir/",
        );
        assert!(!redir.online);
        assert_eq!(redir.status, "blocked");

        // Real HTTPS 200 OK with ssl_verify=0 -> online with pure TCP RTT (120 - 50 = 70ms)!
        let ok = evaluate_https_probe(
            "github.com",
            "GitHub",
            "global",
            "4.236.95.112",
            true,
            "200|0.050|0.120|0.310|0.520|0|4.236.95.112|",
        );
        assert!(ok.online);
        assert_eq!(ok.status, "ok");
        assert_eq!(ok.ping_ms, Some(70));
    }

    #[test]
    fn accepts_ipv6_and_rejects_bogus_addresses() {
        assert!(is_bogus_ip(IpAddr::V4(Ipv4Addr::new(10, 10, 34, 35))));
        assert!(is_bogus_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(!is_bogus_ip("2001:4860:482b:7700::".parse().unwrap()));
    }

    #[test]
    fn detects_apipa_address_and_allows_renew_dhcp() {
        let sample = "   Autoconfiguration IPv4 Address. . : 169.254.12.88(Preferred)\r\n";
        assert_eq!(find_apipa_in_ipconfig(sample).as_deref(), Some("169.254.12.88"));
        assert!(find_apipa_in_ipconfig("   IPv4 Address. . . : 192.168.1.25").is_none());
        assert!(fix_requires_admin("renew-dhcp"));
    }

    #[test]
    fn validates_iran_dns_and_doh_allowlist() {
        assert!(fix_requires_admin("set-dns:mokhaberat"));
        assert!(fix_requires_admin("set-dns:shatel"));
        assert!(fix_requires_admin("set-dns:respina"));
        assert!(fix_requires_admin("set-dns:shecan"));
        assert!(fix_requires_admin("set-doh:cloudflare"));
        assert!(fix_requires_admin("set-doh:shecan"));
        assert!(fix_requires_admin("set-dns-dhcp"));
        assert!(fix_requires_admin("set-mtu:1400"));
        assert!(!fix_requires_admin("set-dns:malicious"));
        assert!(!fix_requires_admin("set-doh:electro")); // no DoH template
        assert!(!fix_requires_admin("set-mtu:500")); // out of safe range
    }
}

const REACHABILITY_TARGETS: &[(&str, &str, &str)] = &[
    // Domestic / Iranian sites (inspired by FilterCheck IranAccess & VODs)
    ("digikala.com", "دیجی‌کالا / Digikala", "iran"),
    ("aparat.com", "آپارات / Aparat", "iran"),
    ("divar.ir", "دیوار / Divar", "iran"),
    ("bpm.shaparak.ir", "شاپرک / Shaparak", "iran"),
    ("isna.ir", "ایسنا / ISNA", "iran"),
    ("irna.ir", "ایرنا / IRNA", "iran"),
    ("namava.ir", "نماوا / Namava", "iran"),
    ("telewebion.ir", "تلوبیون / Telewebion", "iran"),
    // International / Global sites (inspired by FilterCheck RealNet)
    ("google.com", "Google", "global"),
    ("cloudflare.com", "Cloudflare", "global"),
    ("microsoft.com", "Microsoft", "global"),
    ("github.com", "GitHub", "global"),
    ("youtube.com", "YouTube", "global"),
    ("instagram.com", "Instagram", "global"),
    ("telegram.me", "Telegram", "global"),
    ("fa.wikipedia.org", "Wikipedia FA", "global"),
];

fn reachability_probe_url(host: &str) -> String {
    match host {
        "aparat.com" => "https://www.aparat.com/".into(),
        "isna.ir" => "https://www.isna.ir/".into(),
        "irna.ir" => "https://www.irna.ir/".into(),
        "namava.ir" => "https://www.namava.ir/".into(),
        "google.com" => "https://www.google.com/".into(),
        "cloudflare.com" => "https://www.cloudflare.com/cdn-cgi/trace".into(),
        "microsoft.com" => "https://www.microsoft.com/".into(),
        "youtube.com" => "https://www.youtube.com/".into(),
        "instagram.com" => "https://www.instagram.com/".into(),
        _ => format!("https://{host}/"),
    }
}

/// Evaluates a `curl.exe` HTTPS probe line formatted as:
/// `%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_total}|%{ssl_verify_result}|%{remote_ip}|%{redirect_url}`
fn evaluate_https_probe(
    host: &str,
    label: &str,
    group: &str,
    fallback_ip: &str,
    curl_ok: bool,
    raw_out: &str,
) -> SitePingResult {
    // Strip any curl error prefix lines; take the last line containing `|`.
    let line = raw_out
        .lines()
        .rev()
        .find(|l| l.matches('|').count() >= 7)
        .unwrap_or(raw_out.trim());
    let parts: Vec<&str> = line.split('|').collect();

    if parts.len() < 8 {
        let low = raw_out.to_lowercase();
        let is_tls_block = low.contains("ssl")
            || low.contains("tls")
            || low.contains("reset")
            || low.contains("schannel")
            || low.contains("(35)")
            || low.contains("(56)");
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: false,
            status: if is_tls_block { "blocked".into() } else { "offline".into() },
            ping_ms: None,
            resolved_ip: if fallback_ip.is_empty() { None } else { Some(fallback_ip.to_string()) },
            method: "HTTPS/TLS".into(),
            reason: if is_tls_block {
                LocalizedText::new("فیلتر / مسدود (TLS/DPI)", "Blocked (TLS/DPI reset)")
            } else {
                LocalizedText::new("پاسخی دریافت نشد (تایم‌اوت)", "Timeout / Unreachable")
            },
        };
    }

    let code = parts[0].trim().parse::<u16>().unwrap_or(0);
    let dns_s = parts[1].trim().parse::<f64>().unwrap_or(0.0);
    let conn_s = parts[2].trim().parse::<f64>().unwrap_or(0.0);
    let tls_s = parts[3].trim().parse::<f64>().unwrap_or(0.0);
    let ssl_verify = parts[5].trim();
    let remote_ip = parts[6].trim();
    let redir = parts[7].trim().to_lowercase();

    let ip_opt = if !remote_ip.is_empty() {
        Some(remote_ip.to_string())
    } else if !fallback_ip.is_empty() {
        Some(fallback_ip.to_string())
    } else {
        None
    };

    // Sinkhole / blockpage redirect detection (Iran filtering signature)
    if redir.contains("peyvandha.ir") || redir.contains("10.10.34.") || remote_ip.starts_with("10.10.34.") {
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: false,
            status: "blocked".into(),
            ping_ms: None,
            resolved_ip: ip_opt,
            method: "HTTPS/TLS".into(),
            reason: LocalizedText::new("فیلتر / هدایت به صفحه مسدودی", "Blocked (ISP block redirect)"),
        };
    }

    // Pure TCP RTT excluding DNS lookup time
    let rtt_ms = if conn_s > dns_s && conn_s > 0.0 {
        Some(((conn_s - dns_s) * 1000.0).round().max(1.0) as u32)
    } else if conn_s > 0.0 {
        Some((conn_s * 1000.0).round().max(1.0) as u32)
    } else {
        None
    };

    if code == 0 || !curl_ok {
        // TCP connected yet TLS handshake failed/stalled, or invalid SSL certificate -> DPI/SNI filter!
        let dpi_or_ssl = ssl_verify != "0" || (conn_s > 0.0 && tls_s <= 0.0) || raw_out.contains("(35)") || raw_out.contains("(56)");
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: false,
            status: if dpi_or_ssl { "blocked".into() } else { "offline".into() },
            ping_ms: None,
            resolved_ip: ip_opt,
            method: "HTTPS/TLS".into(),
            reason: if ssl_verify != "0" {
                LocalizedText::new("فیلتر / خطای گواهی SSL", "Blocked / Invalid TLS cert")
            } else if dpi_or_ssl {
                LocalizedText::new("فیلتر / مسدود (TLS/DPI)", "Blocked (TLS/DPI dropped)")
            } else {
                LocalizedText::new("پاسخی دریافت نشد (تایم‌اوت)", "Timeout / Unreachable")
            },
        };
    }

    if ssl_verify != "0" {
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: false,
            status: "blocked".into(),
            ping_ms: None,
            resolved_ip: ip_opt,
            method: "HTTPS/TLS".into(),
            reason: LocalizedText::new("گواهی SSL نامعتبر (احتمال فیلتر/تداخل)", "Invalid SSL cert (possible interception)"),
        };
    }

    if code == 451 {
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: false,
            status: "blocked".into(),
            ping_ms: None,
            resolved_ip: ip_opt,
            method: "HTTPS".into(),
            reason: LocalizedText::new("مسدود (HTTP 451)", "Blocked (HTTP 451)"),
        };
    }

    if code == 403 {
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: false,
            status: "restricted".into(),
            ping_ms: rtt_ms,
            resolved_ip: ip_opt,
            method: "HTTPS".into(),
            reason: LocalizedText::new("محدودشده از سمت سایت (HTTP 403)", "Restricted / Forbidden (HTTP 403)"),
        };
    }

    if (200..400).contains(&code) || code == 401 || code == 405 {
        let ms_txt = rtt_ms.map(|m| format!("{m}ms")).unwrap_or_else(|| "OK".into());
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: true,
            status: "ok".into(),
            ping_ms: rtt_ms,
            resolved_ip: ip_opt,
            method: "HTTPS".into(),
            reason: LocalizedText::new(
                format!("باز شد — HTTP {code} ({ms_txt})"),
                format!("Loaded — HTTP {code} ({ms_txt})"),
            ),
        };
    }

    SitePingResult {
        host: host.to_string(),
        label: label.to_string(),
        group: group.to_string(),
        online: false,
        status: "offline".into(),
        ping_ms: rtt_ms,
        resolved_ip: ip_opt,
        method: "HTTPS".into(),
        reason: LocalizedText::new(format!("پاسخ ناموفق (HTTP {code})"), format!("HTTP error {code}")),
    }
}

pub fn parse_ipwho_json(raw: &str) -> Option<NetworkIdentity> {
    let val: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    if !val["success"].as_bool().unwrap_or(false) {
        return None;
    }
    let ip = val["ip"].as_str()?.trim();
    if ip.is_empty() {
        return None;
    }
    let isp = val["connection"]["isp"]
        .as_str()
        .or_else(|| val["connection"]["org"].as_str())
        .unwrap_or("")
        .to_string();
    Some(NetworkIdentity {
        success: true,
        ip: ip.to_string(),
        country: val["country"].as_str().unwrap_or("").to_string(),
        country_code: val["country_code"].as_str().unwrap_or("").to_uppercase(),
        city: val["city"].as_str().unwrap_or("").to_string(),
        isp,
        source: "ipwho.is".into(),
    })
}

pub fn parse_ipapi_json(raw: &str) -> Option<NetworkIdentity> {
    let val: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    if val["status"].as_str() != Some("success") {
        return None;
    }
    let ip = val["query"].as_str()?.trim();
    if ip.is_empty() {
        return None;
    }
    Some(NetworkIdentity {
        success: true,
        ip: ip.to_string(),
        country: val["country"].as_str().unwrap_or("").to_string(),
        country_code: val["countryCode"].as_str().unwrap_or("").to_uppercase(),
        city: val["city"].as_str().unwrap_or("").to_string(),
        isp: val["isp"].as_str().unwrap_or("").to_string(),
        source: "ip-api.com".into(),
    })
}

pub fn parse_ipify_json(raw: &str) -> Option<NetworkIdentity> {
    let val: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let ip = val["ip"].as_str()?.trim();
    if ip.is_empty() {
        return None;
    }
    Some(NetworkIdentity {
        success: true,
        ip: ip.to_string(),
        country: String::new(),
        country_code: String::new(),
        city: String::new(),
        isp: String::new(),
        source: "api.ipify.org".into(),
    })
}

/// Fetches the user's current public IP, country, city, and ISP using Windows' built-in `curl.exe`
/// (hidden window, zero extra TLS dependencies, 3-provider fallback matching FilterCheck's pattern).
pub fn lookup_public_identity() -> NetworkIdentity {
    let (ok1, out1) = run_hidden("curl.exe", &["-sL", "--max-time", "5", "https://ipwho.is/"]);
    if ok1 {
        if let Some(id) = parse_ipwho_json(&out1) {
            return id;
        }
    }
    let (ok2, out2) = run_hidden(
        "curl.exe",
        &[
            "-sL",
            "--max-time",
            "5",
            "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,query",
        ],
    );
    if ok2 {
        if let Some(id) = parse_ipapi_json(&out2) {
            return id;
        }
    }
    let (ok3, out3) = run_hidden("curl.exe", &["-sL", "--max-time", "4", "https://api.ipify.org?format=json"]);
    if ok3 {
        if let Some(id) = parse_ipify_json(&out3) {
            return id;
        }
    }
    NetworkIdentity {
        success: false,
        ip: String::new(),
        country: String::new(),
        country_code: String::new(),
        city: String::new(),
        isp: String::new(),
        source: "offline".into(),
    }
}

/// Returns `None` if any resolved IPv4 is a filtering sinkhole (e.g. `10.10.34.x`, `0.0.0.0`, `127.x`).
fn classify_dns_ips(ips: &[IpAddr]) -> Option<IpAddr> {
    if ips.is_empty() {
        return None;
    }
    for ip in ips {
        if let IpAddr::V4(v4) = ip {
            if is_bogus_ipv4(*v4) {
                return None;
            }
        }
    }
    ips.iter()
        .copied()
        .find(|ip| matches!(ip, IpAddr::V4(_)))
        .or_else(|| ips.first().copied())
}

fn tcp_connect_ip_ms(ip: IpAddr, port: u16, timeout_ms: u64) -> Option<u32> {
    let addr = SocketAddr::new(ip, port);
    let t0 = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).ok()?;
    Some(t0.elapsed().as_millis().max(1) as u32)
}

pub fn check_single_site(host: &str, label: &str, group: &str) -> SitePingResult {
    let ips: Vec<IpAddr> = match (host, 443).to_socket_addrs() {
        Ok(iter) => iter.map(|a| a.ip()).collect(),
        Err(_) => {
            return SitePingResult {
                host: host.to_string(),
                label: label.to_string(),
                group: group.to_string(),
                online: false,
                status: "dns_error".into(),
                ping_ms: None,
                resolved_ip: None,
                method: "DNS".into(),
                reason: LocalizedText::new("خطای DNS (دامنه پیدا نشد)", "DNS lookup failed"),
            };
        }
    };

    let Some(target_ip) = classify_dns_ips(&ips) else {
        let first = ips.first().map(|ip| ip.to_string());
        return SitePingResult {
            host: host.to_string(),
            label: label.to_string(),
            group: group.to_string(),
            online: false,
            status: "blocked".into(),
            ping_ms: None,
            resolved_ip: first,
            method: "DNS".into(),
            reason: LocalizedText::new("فیلتر / مسدود (DNS Sinkhole)", "Blocked (DNS sinkhole)"),
        };
    };

    let ip_str = target_ip.to_string();
    let url = reachability_probe_url(host);
    // Use GET (discarding body) only for Cloudflare /cdn-cgi/trace (returns 200 on GET, 404 on HEAD); HEAD everywhere else for speed.
    let is_cf_trace = host == "cloudflare.com";
    let mut args = vec![
        "-sS",
        "-o",
        "NUL",
        "-A",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "--connect-timeout",
        "4",
        "--max-time",
        "7",
        "-w",
        "%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_total}|%{ssl_verify_result}|%{remote_ip}|%{redirect_url}",
    ];
    if !is_cf_trace {
        args.push("-I");
    }
    args.push(&url);

    // Real HTTPS TLS+SNI check (NEVER falls back to ICMP/bare TCP so DPI-filtered sites stay honestly blocked!).
    let (ok, out) = run_hidden("curl.exe", &args);
    evaluate_https_probe(host, label, group, &ip_str, ok, &out)
}

/// Parallel FilterCheck-inspired check: fetches public IP/location AND pings 8 Iranian + 8 Global sites.
pub fn run_reachability_check() -> ReachabilityReport {
    let now = Utc::now().timestamp_millis();
    let (identity, sites) = std::thread::scope(|s| {
        let id_handle = s.spawn(lookup_public_identity);
        let site_handles: Vec<_> = REACHABILITY_TARGETS
            .iter()
            .map(|(host, label, group)| s.spawn(move || check_single_site(host, label, group)))
            .collect();

        let id = id_handle.join().unwrap_or(NetworkIdentity {
            success: false,
            ip: String::new(),
            country: String::new(),
            country_code: String::new(),
            city: String::new(),
            isp: String::new(),
            source: "error".into(),
        });
        let results: Vec<SitePingResult> = site_handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect();
        (id, results)
    });

    let iran_total = sites.iter().filter(|x| x.group == "iran").count() as u32;
    let iran_online = sites.iter().filter(|x| x.group == "iran" && x.online).count() as u32;
    let global_total = sites.iter().filter(|x| x.group == "global").count() as u32;
    let global_online = sites.iter().filter(|x| x.group == "global" && x.online).count() as u32;

    ReachabilityReport {
        checked_at_ms: now,
        identity,
        iran_online,
        iran_total,
        global_online,
        global_total,
        sites,
    }
}
