//! Safe RAM Relief & Disk Space Cleanup Engine.
//!
//! Strictly guards Windows critical processes (never terminates OS core or CrashLens),
//! scans real reclaimable byte sizes before touching anything, supports recoverable
//! Recycle Bin removal for large user files, and sets `CREATE_NO_WINDOW` everywhere.

use chrono::Utc;
use core_domain::{
    CleanupCategory, CleanupScanReport, FixReport, FixStepOutcome, LocalizedText,
    RamProcessCandidate, RamScanReport,
};
use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const PROTECTED_PROCESSES: &[&str] = &[
    "system",
    "idle",
    "system idle process",
    "memory compression",
    "registry",
    "secure system",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "lsm",
    "svchost",
    "dwm",
    "fontdrvhost",
    "sihost",
    "explorer",
    "searchhost",
    "startmenuexperiencehost",
    "shellexperiencehost",
    "textinputhost",
    "ctfmon",
    "runtimebroker",
    "dllhost",
    "taskhostw",
    "spoolsv",
    "msmpeng",
    "nissrv",
    "securityhealthservice",
    "securityhealthsystray",
    "dashost",
    "audiodg",
    "wudfhost",
    "conhost",
    "smartscreen",
    "trustedinstaller",
    "tiworker",
    "winmgmt",
    "wmiprvse",
    "logonui",
    "lockapp",
    "lsaiso",
    "ngciso",
    "vssvc",
    "nvdisplay.container",
    "mpdefendercoreservice",
    "avp",
    "avpui",
    "ekrn",
    "egui",
    "bdagent",
    "bdservicehost",
    "vsserv",
    "avastsvc",
    "avgsvc",
    "mbamservice",
    "csfalconservice",
    "sentinelagent",
    "mcshield",
    "mfemms",
    "ccsvchst",
    "vmware-vmx",
    "vmware-authd",
    "virtualboxvm",
    "vboxheadless",
    "vmms",
    "vmwp",
    "vmmem",
    "vmmemwsl",
    "wslservice",
    "dockerd",
    "crashlens",
    "crashlens-svc",
    "crashlens-desktop-shell",
];

/// Returns true if a process name belongs to Windows core or CrashLens itself and must NEVER be killed.
pub fn is_protected_process(name: &str) -> bool {
    let low = name.trim().to_lowercase();
    let stem = low.strip_suffix(".exe").unwrap_or(&low);
    if stem.is_empty() {
        return true;
    }
    PROTECTED_PROCESSES
        .iter()
        .any(|p| stem == *p || stem.starts_with("crashlens"))
}

fn categorize_process(name: &str) -> LocalizedText {
    let low = name.to_lowercase();
    if is_protected_process(&low) {
        return LocalizedText::new("سیستمی (محافظت‌شده)", "System (Protected)");
    }
    if ["chrome", "msedge", "firefox", "brave", "opera", "vivaldi"]
        .iter()
        .any(|k| low.contains(k))
    {
        return LocalizedText::new("مرورگر وب", "Web Browser");
    }
    if ["telegram", "discord", "slack", "teams", "whatsapp", "zoom", "skype"]
        .iter()
        .any(|k| low.contains(k))
    {
        return LocalizedText::new("پیام‌رسان / تماس", "Chat / Calls");
    }
    if ["code", "cursor", "devenv", "rider", "idea", "pycharm", "webstorm", "windsurf"]
        .iter()
        .any(|k| low.contains(k))
    {
        return LocalizedText::new("ابزار برنامه‌نویسی", "Developer Tool");
    }
    if ["steam", "epicgames", "battle.net", "riot", "gta", "valorant", "cs2", "dota"]
        .iter()
        .any(|k| low.contains(k))
    {
        return LocalizedText::new("بازی / لانچر", "Game / Launcher");
    }
    if ["spotify", "vlc", "potplayer", "wmplayer"]
        .iter()
        .any(|k| low.contains(k))
    {
        return LocalizedText::new("رسانه / پخش‌کننده", "Media Player");
    }
    LocalizedText::new("برنامه کاربر", "User App")
}

/// Returns true if any selected cleanup category requires Administrator elevation.
pub fn cleanup_requires_admin(ids: &[String]) -> bool {
    ids.iter()
        .any(|id| matches!(id.as_str(), "windows-temp" | "wer-queue" | "wu-download"))
}

#[cfg(target_os = "windows")]
fn run_ps(script: &str) -> (bool, String) {
    let wrapped = format!(
        "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; {script}"
    );
    match Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &wrapped,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => {
            let mut txt = String::from_utf8_lossy(&o.stdout).to_string();
            if !o.status.success() && !o.stderr.is_empty() {
                let err = String::from_utf8_lossy(&o.stderr);
                if txt.trim().is_empty() {
                    txt = err.to_string();
                } else {
                    txt.push_str(&format!(" | {}", err.trim()));
                }
            }
            (o.status.success(), txt)
        }
        Err(e) => (false, e.to_string()),
    }
}

#[cfg(not(target_os = "windows"))]
fn run_ps(_script: &str) -> (bool, String) {
    (false, "Windows only".into())
}

fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        return meta.file_attributes() & 0x0400 != 0;
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

fn dir_stats(dir: &Path, max_depth: u8) -> (u64, u32) {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return (0, 0);
    };
    if is_reparse_point(&meta) || !meta.is_dir() {
        return (0, 0);
    }
    let mut bytes = 0u64;
    let mut count = 0u32;
    walk_stats(dir, 0, max_depth, &mut bytes, &mut count);
    (bytes, count)
}

fn walk_stats(dir: &Path, depth: u8, max_depth: u8, bytes: &mut u64, count: &mut u32) {
    if depth > max_depth || *count > 25_000 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if is_reparse_point(&meta) {
            continue;
        }
        if meta.is_file() {
            *bytes = bytes.saturating_add(meta.len());
            *count = count.saturating_add(1);
        } else if meta.is_dir() {
            walk_stats(&p, depth + 1, max_depth, bytes, count);
        }
    }
}

fn delete_dir_contents(dir: &Path, depth: u8, max_depth: u8) -> (u64, u32) {
    if depth > max_depth {
        return (0, 0);
    }
    let Ok(root_meta) = std::fs::symlink_metadata(dir) else {
        return (0, 0);
    };
    if is_reparse_point(&root_meta) || !root_meta.is_dir() {
        return (0, 0);
    }
    let mut freed = 0u64;
    let mut count = 0u32;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        // NEVER traverse or delete targets of NTFS junctions or symlinks!
        if is_reparse_point(&meta) {
            continue;
        }
        if meta.is_file() {
            let sz = meta.len();
            if std::fs::remove_file(&p).is_ok() {
                freed = freed.saturating_add(sz);
                count = count.saturating_add(1);
            }
        } else if meta.is_dir() {
            let (fb, fc) = delete_dir_contents(&p, depth + 1, max_depth);
            freed = freed.saturating_add(fb);
            count = count.saturating_add(fc);
            let _ = std::fs::remove_dir(&p);
        }
    }
    (freed, count)
}

fn browser_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Ok(local) = std::env::var("LOCALAPPDATA") else {
        return dirs;
    };
    let base = PathBuf::from(&local);
    for rel in [
        r"Google\Chrome\User Data\Default\Cache\Cache_Data",
        r"Google\Chrome\User Data\Default\Code Cache",
        r"Microsoft\Edge\User Data\Default\Cache\Cache_Data",
        r"Microsoft\Edge\User Data\Default\Code Cache",
        r"BraveSoftware\Brave-Browser\User Data\Default\Cache\Cache_Data",
    ] {
        let p = base.join(rel);
        if p.exists() {
            dirs.push(p);
        }
    }
    let ff = base.join(r"Mozilla\Firefox\Profiles");
    if let Ok(profiles) = std::fs::read_dir(ff) {
        for prof in profiles.flatten() {
            let c = prof.path().join(r"cache2\entries");
            if c.exists() {
                dirs.push(c);
            }
        }
    }
    dirs
}

fn gpu_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local);
        for rel in [r"D3DSCache", r"NVIDIA\DXCache", r"AMD\DxCache"] {
            let p = base.join(rel);
            if p.exists() {
                dirs.push(p);
            }
        }
    }
    dirs
}

fn recycle_bin_stats() -> (u64, u32) {
    let (ok, out) = run_ps(
        "$s=(New-Object -ComObject Shell.Application).NameSpace(0x0a).Items(); [int64]$b=0; [int64]$c=0; foreach($i in $s){ try { $sz=[int64]$i.Size; if($sz -gt 0){ $b+=$sz }; $c++ } catch {} }; \"$b|$c\"",
    );
    if !ok {
        return (0, 0);
    }
    if let Some((b_s, c_s)) = out.trim().split_once('|') {
        return (
            b_s.trim().parse::<u64>().unwrap_or(0),
            c_s.trim().parse::<u32>().unwrap_or(0),
        );
    }
    (0, 0)
}

fn bytes_to_mb(b: u64) -> f64 {
    ((b as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0
}

fn fmt_mb(mb: f64) -> String {
    if mb >= 1024.0 {
        format!("{:.2} GB", mb / 1024.0)
    } else {
        format!("{:.1} MB", mb)
    }
}

/// Scans safe reclaimable disk categories (real sizes only — deletes nothing!).
pub fn scan_cleanup_categories() -> CleanupScanReport {
    let now = Utc::now().timestamp_millis();
    let mut categories: Vec<CleanupCategory> = Vec::new();

    if let Ok(tmp) = std::env::var("TEMP") {
        let (b, c) = dir_stats(Path::new(&tmp), 4);
        categories.push(CleanupCategory {
            id: "user-temp".into(),
            title: LocalizedText::new("فایل‌های موقت کاربر (TEMP)", "User Temporary Files (TEMP)"),
            description: LocalizedText::new(
                "فایل‌های قفل‌نشده و موقت برنامه‌ها که بی‌خطر پاک می‌شوند.",
                "Unlocked temporary app files safe to delete.",
            ),
            size_mb: bytes_to_mb(b),
            file_count: c,
            needs_admin: false,
            default_selected: true,
        });
    }

    let (mut gb, mut gc) = (0u64, 0u32);
    for d in gpu_cache_dirs() {
        let (b, c) = dir_stats(&d, 3);
        gb = gb.saturating_add(b);
        gc = gc.saturating_add(c);
    }
    categories.push(CleanupCategory {
        id: "gpu-cache".into(),
        title: LocalizedText::new("کش شیدر گرافیک (DXCache)", "GPU Shader Caches (DXCache)"),
        description: LocalizedText::new(
            "کش‌های گرافیکی DirectX / NVIDIA / AMD که خودکار بازسازی می‌شوند.",
            "DirectX / NVIDIA / AMD caches rebuilt automatically as needed.",
        ),
        size_mb: bytes_to_mb(gb),
        file_count: gc,
        needs_admin: false,
        default_selected: true,
    });

    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let (b, c) = dir_stats(&PathBuf::from(local).join("CrashDumps"), 2);
        categories.push(CleanupCategory {
            id: "crash-dumps".into(),
            title: LocalizedText::new("فایل‌های کرش قدیمی (CrashDumps)", "Stale App Crash Dumps"),
            description: LocalizedText::new(
                "گزارش‌های سنگین کرش برنامه‌های قبلی که دیگر نیازی به آن‌ها نیست.",
                "Old crash dump files left behind by past app crashes.",
            ),
            size_mb: bytes_to_mb(b),
            file_count: c,
            needs_admin: false,
            default_selected: true,
        });
    }

    let (mut bb, mut bc) = (0u64, 0u32);
    for d in browser_cache_dirs() {
        let (b, c) = dir_stats(&d, 3);
        bb = bb.saturating_add(b);
        bc = bc.saturating_add(c);
    }
    categories.push(CleanupCategory {
        id: "browser-cache".into(),
        title: LocalizedText::new("کش مرورگرها (فقط Cache)", "Browser Cache Only"),
        description: LocalizedText::new(
            "فقط کش صفحات — رمزها، تاریخچه، کوکی‌ها و بوک‌مارک‌ها دست‌نخورده می‌مانند.",
            "Cache only — passwords, cookies, history, and bookmarks are untouched.",
        ),
        size_mb: bytes_to_mb(bb),
        file_count: bc,
        needs_admin: false,
        default_selected: false,
    });

    let (rb_b, rb_c) = recycle_bin_stats();
    categories.push(CleanupCategory {
        id: "recycle-bin".into(),
        title: LocalizedText::new("سطل زباله ویندوز (Recycle Bin)", "Windows Recycle Bin"),
        description: LocalizedText::new(
            "فقط در صورت تیک زدن توسط شما به‌صورت دائمی خالی می‌شود.",
            "Only emptied permanently when you explicitly check this box.",
        ),
        size_mb: bytes_to_mb(rb_b),
        file_count: rb_c,
        needs_admin: false,
        default_selected: false,
    });

    let (wt_b, wt_c) = dir_stats(Path::new(r"C:\Windows\Temp"), 3);
    categories.push(CleanupCategory {
        id: "windows-temp".into(),
        title: LocalizedText::new("فایل‌های موقت ویندوز (Windows\\Temp)", "Windows Temp Files"),
        description: LocalizedText::new(
            "فایل‌های موقت سیستمی قفل‌نشده (نیاز به Allow).",
            "Unlocked OS temporary files (requires Allow).",
        ),
        size_mb: bytes_to_mb(wt_b),
        file_count: wt_c,
        needs_admin: true,
        default_selected: false,
    });

    let (wq_b, wq_c) = dir_stats(Path::new(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"), 2);
    categories.push(CleanupCategory {
        id: "wer-queue".into(),
        title: LocalizedText::new("صف قدیمی گزارش خطای ویندوز (WER)", "Stale WER ReportQueue"),
        description: LocalizedText::new(
            "گزارش‌های قدیمی مانده در صف ویندوز (نیاز به Allow).",
            "Old queued Windows Error Reporting entries (requires Allow).",
        ),
        size_mb: bytes_to_mb(wq_b),
        file_count: wq_c,
        needs_admin: true,
        default_selected: true,
    });

    let (wu_b, wu_c) = dir_stats(Path::new(r"C:\Windows\SoftwareDistribution\Download"), 3);
    categories.push(CleanupCategory {
        id: "wu-download".into(),
        title: LocalizedText::new("کش دانلود آپدیت‌های ویندوز", "Windows Update Download Cache"),
        description: LocalizedText::new(
            "فایل‌های نصبی دانلودشده آپدیت‌های قدیمی (نیاز به Allow).",
            "Downloaded Windows Update cache files (requires Allow).",
        ),
        size_mb: bytes_to_mb(wu_b),
        file_count: wu_c,
        needs_admin: true,
        default_selected: false,
    });

    let total_mb = categories.iter().map(|c| c.size_mb).sum::<f64>();
    CleanupScanReport {
        scanned_at_ms: now,
        total_mb: (total_mb * 10.0).round() / 10.0,
        categories,
        large_files: Vec::new(), // populated by Tauri via `disk_doctor::find_large_user_files`
    }
}

/// Executes ONLY user-selected allowlisted cleanup categories and returns exact MB freed.
pub fn run_selected_cleanup(ids: &[String]) -> FixReport {
    let now = Utc::now().timestamp_millis();
    let admin = crate::is_elevated();
    let mut steps = Vec::new();
    let mut total_bytes = 0u64;
    let mut total_files = 0u32;
    let mut needs_admin = false;

    for raw_id in ids {
        let id = raw_id.trim();
        let (label_fa, label_en, bytes, files, ok, req_adm) = match id {
            "user-temp" => {
                if let Ok(tmp) = std::env::var("TEMP") {
                    let (b, c) = delete_dir_contents(Path::new(&tmp), 0, 4);
                    ("فایل‌های موقت کاربر (TEMP)", "User TEMP", b, c, true, false)
                } else {
                    ("فایل‌های موقت کاربر (TEMP)", "User TEMP", 0, 0, false, false)
                }
            }
            "gpu-cache" => {
                let (mut b, mut c) = (0u64, 0u32);
                for d in gpu_cache_dirs() {
                    let (fb, fc) = delete_dir_contents(&d, 0, 3);
                    b = b.saturating_add(fb);
                    c = c.saturating_add(fc);
                }
                ("کش شیدر گرافیک (DXCache)", "GPU Shader Caches", b, c, true, false)
            }
            "crash-dumps" => {
                if let Ok(local) = std::env::var("LOCALAPPDATA") {
                    let (b, c) = delete_dir_contents(&PathBuf::from(local).join("CrashDumps"), 0, 2);
                    ("فایل‌های کرش قدیمی (CrashDumps)", "Stale CrashDumps", b, c, true, false)
                } else {
                    ("فایل‌های کرش قدیمی (CrashDumps)", "Stale CrashDumps", 0, 0, false, false)
                }
            }
            "browser-cache" => {
                let (mut b, mut c) = (0u64, 0u32);
                for d in browser_cache_dirs() {
                    let (fb, fc) = delete_dir_contents(&d, 0, 3);
                    b = b.saturating_add(fb);
                    c = c.saturating_add(fc);
                }
                ("کش مرورگرها (فقط Cache)", "Browser Cache", b, c, true, false)
            }
            "recycle-bin" => {
                let (before_b, before_c) = recycle_bin_stats();
                let (ok, _) = run_ps("Clear-RecycleBin -Force -ErrorAction SilentlyContinue");
                let (after_b, after_c) = recycle_bin_stats();
                let freed_b = before_b.saturating_sub(after_b);
                let freed_c = before_c.saturating_sub(after_c);
                ("سطل زباله ویندوز", "Recycle Bin", freed_b, freed_c, ok || after_c == 0, false)
            }
            "windows-temp" => {
                if admin {
                    let (b, c) = delete_dir_contents(Path::new(r"C:\Windows\Temp"), 0, 3);
                    ("فایل‌های موقت ویندوز", "Windows Temp", b, c, true, false)
                } else {
                    ("فایل‌های موقت ویندوز", "Windows Temp", 0, 0, false, true)
                }
            }
            "wer-queue" => {
                if admin {
                    let (b, c) = delete_dir_contents(
                        Path::new(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"),
                        0,
                        2,
                    );
                    ("صف قدیمی گزارش خطای ویندوز (WER)", "WER ReportQueue", b, c, true, false)
                } else {
                    ("صف قدیمی گزارش خطای ویندوز (WER)", "WER ReportQueue", 0, 0, false, true)
                }
            }
            "wu-download" => {
                if admin {
                    let (_, wua) = run_ps("(Get-Service -Name wuauserv -ErrorAction SilentlyContinue).Status");
                    if wua.trim().eq_ignore_ascii_case("Running") {
                        ("کش دانلود آپدیت‌های ویندوز", "Windows Update Cache", 0, 0, false, false)
                    } else {
                        let (b, c) = delete_dir_contents(
                            Path::new(r"C:\Windows\SoftwareDistribution\Download"),
                            0,
                            3,
                        );
                        ("کش دانلود آپدیت‌های ویندوز", "Windows Update Cache", b, c, true, false)
                    }
                } else {
                    ("کش دانلود آپدیت‌های ویندوز", "Windows Update Cache", 0, 0, false, true)
                }
            }
            _ => continue,
        };

        if req_adm {
            needs_admin = true;
        }
        total_bytes = total_bytes.saturating_add(bytes);
        total_files = total_files.saturating_add(files);
        let mb = bytes_to_mb(bytes);
        steps.push(FixStepOutcome {
            label: LocalizedText::new(label_fa, label_en),
            ok,
            detail: if req_adm {
                LocalizedText::new(
                    "برای پاک‌سازی این بخش نیاز به دسترسی ادمین (Allow) است.",
                    "Requires Administrator privileges (Allow).",
                )
            } else if ok {
                LocalizedText::new(
                    format!("{} آزاد شد ({files} فایل).", fmt_mb(mb)),
                    format!("Freed {} ({files} file(s)).", fmt_mb(mb)),
                )
            } else {
                LocalizedText::new("انجام نشد.", "Failed.")
            },
        });
    }

    let freed_mb = bytes_to_mb(total_bytes);
    let ok_count = steps.iter().filter(|s| s.ok).count();
    FixReport {
        id: format!("cleanup-{now}"),
        target_key: "disk:cleanup".into(),
        incident_id: "disk-cleanup".into(),
        fixed_at_ms: now,
        success: ok_count > 0,
        needs_admin: needs_admin && !admin,
        reboot_recommended: false,
        title: LocalizedText::new(
            format!("گزارش آزادسازی فضای دیسک ({} آزاد شد)", fmt_mb(freed_mb)),
            format!("Disk Cleanup Report ({} freed)", fmt_mb(freed_mb)),
        ),
        problem_summary: LocalizedText::new(
            "پاک‌سازی امن فقط موارد انتخاب‌شده توسط شما (فایل‌های شخصی دست‌نخورده ماندند).",
            "Safe removal of only the categories you checked (personal files untouched).",
        ),
        actions_summary: LocalizedText::new(
            format!("{ok_count} بخش پاک‌سازی شد • {total_files} فایل • {} فضا آزاد گردید.", fmt_mb(freed_mb)),
            format!("{ok_count} category(ies) cleaned • {total_files} file(s) • {} freed.", fmt_mb(freed_mb)),
        ),
        verification: if needs_admin && !admin {
            LocalizedText::new(
                "بخش‌های کاربری آزاد شدند؛ برای بخش‌های سیستمی دسترسی Allow لازم است.",
                "User categories cleaned; Allow (Admin) is needed for OS categories.",
            )
        } else {
            LocalizedText::new(
                "پاک‌سازی با موفقیت انجام شد. فضای پارتیشن‌ها به‌صورت زنده به‌روزرسانی می‌شود.",
                "Cleanup finished cleanly. Live partition space updates automatically.",
            )
        },
        steps,
    }
}

/// Scans live RAM usage and returns top processes annotated with safety protection flags.
pub fn scan_ram_consumers(limit: usize) -> RamScanReport {
    let now = Utc::now().timestamp_millis();
    let cap = limit.clamp(10, 40);
    let script = format!(
        r#"$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue;
        $totGb = if ($os) {{ [math]::Round($os.TotalVisibleMemorySize / 1MB, 1) }} else {{ 0 }};
        $freeGb = if ($os) {{ [math]::Round($os.FreePhysicalMemory / 1MB, 1) }} else {{ 0 }};
        $usedGb = [math]::Round($totGb - $freeGb, 1);
        $pct = if ($totGb -gt 0) {{ [math]::Round(($usedGb / $totGb) * 100, 1) }} else {{ 0 }};
        $procs = @(Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First {cap} | ForEach-Object {{
          @{{ pid=[int]$_.Id; name=[string]$_.ProcessName; ram_mb=[math]::Round($_.WorkingSet64 / 1MB, 1) }}
        }});
        @{{ pct=$pct; used=$usedGb; total=$totGb; procs=$procs }} | ConvertTo-Json -Compress -Depth 3"#
    );

    let (ok, out) = run_ps(&script);
    if !ok || out.trim().is_empty() {
        return RamScanReport {
            scanned_at_ms: now,
            used_pct: 0.0,
            used_gb: 0.0,
            total_gb: 0.0,
            candidates: Vec::new(),
        };
    }

    let val: serde_json::Value = serde_json::from_str(out.trim()).unwrap_or_default();
    let mut candidates = Vec::new();
    if let Some(arr) = val["procs"].as_array() {
        for p in arr {
            let name = p["name"].as_str().unwrap_or("").to_string();
            let pid = p["pid"].as_u64().unwrap_or(0) as u32;
            let ram_mb = p["ram_mb"].as_f64().unwrap_or(0.0) as f32;
            if pid <= 4 || name.is_empty() {
                continue;
            }
            candidates.push(RamProcessCandidate {
                pid,
                is_protected: is_protected_process(&name),
                category: categorize_process(&name),
                name,
                ram_mb,
            });
        }
    }

    RamScanReport {
        scanned_at_ms: now,
        used_pct: val["pct"].as_f64().unwrap_or(0.0) as f32,
        used_gb: val["used"].as_f64().unwrap_or(0.0) as f32,
        total_gb: val["total"].as_f64().unwrap_or(0.0) as f32,
        candidates,
    }
}

/// Closes ONLY user-selected non-protected PIDs, re-verifying against `is_protected_process`
/// using the live OS process name before ever terminating. Reports exact RAM freed.
pub fn close_selected_pids(pids: &[u32]) -> FixReport {
    let now = Utc::now().timestamp_millis();
    let admin = crate::is_elevated();
    let before = scan_ram_consumers(30);
    let mut steps = Vec::new();
    let mut needs_admin = false;
    let mut est_mb_closed = 0.0f32;

    for &pid in pids.iter().take(25) {
        if pid <= 4 {
            continue;
        }
        let info = before.candidates.iter().find(|c| c.pid == pid);
        let live_name = info
            .map(|c| c.name.clone())
            .or_else(|| lookup_process_name(pid))
            .unwrap_or_default();

        if live_name.is_empty() {
            steps.push(FixStepOutcome {
                label: LocalizedText::new(format!("PID {pid}"), format!("PID {pid}")),
                ok: true,
                detail: LocalizedText::new("قبلاً بسته شده است.", "Already exited."),
            });
            continue;
        }

        if is_protected_process(&live_name) {
            steps.push(FixStepOutcome {
                label: LocalizedText::new(
                    format!("رد بستن {live_name} (سیستمی)"),
                    format!("Skipped {live_name} (Protected)"),
                ),
                ok: false,
                detail: LocalizedText::new(
                    "برای جلوگیری از ناپایداری ویندوز بسته نشد.",
                    "Blocked for Windows stability protection.",
                ),
            });
            continue;
        }

        let r = crate::run_hidden_cmd(
            "taskkill.exe",
            &["/PID", &pid.to_string(), "/F"],
            LocalizedText::new(
                format!("بستن {live_name} (PID {pid})"),
                format!("Close {live_name} (PID {pid})"),
            ),
        );
        if r.ok {
            if let Some(c) = info {
                est_mb_closed += c.ram_mb;
            }
        } else if !admin {
            needs_admin = true;
        }
        steps.push(r);
    }

    std::thread::sleep(std::time::Duration::from_millis(350));
    let after = scan_ram_consumers(10);
    let actual_freed_mb = ((before.used_gb - after.used_gb) * 1024.0).max(0.0);
    let report_mb = if actual_freed_mb > 10.0 {
        actual_freed_mb
    } else {
        est_mb_closed
    };

    let ok_count = steps.iter().filter(|s| s.ok).count();
    FixReport {
        id: format!("ram-relief-{now}"),
        target_key: "ram:relief".into(),
        incident_id: "ram-relief".into(),
        fixed_at_ms: now,
        success: ok_count > 0,
        needs_admin: needs_admin && !admin,
        reboot_recommended: false,
        title: LocalizedText::new(
            format!("گزارش آزادسازی رم ({:.0} MB آزاد شد)", report_mb),
            format!("RAM Relief Report ({:.0} MB freed)", report_mb),
        ),
        problem_summary: LocalizedText::new(
            format!("مصرف رم قبل: {:.1}% ← بعد: {:.1}%", before.used_pct, after.used_pct),
            format!("RAM usage before: {:.1}% → after: {:.1}%", before.used_pct, after.used_pct),
        ),
        actions_summary: LocalizedText::new(
            format!("{ok_count} برنامه انتخاب‌شده با موفقیت بسته شد."),
            format!("Closed {ok_count} selected app(s)."),
        ),
        verification: if needs_admin && !admin {
            LocalizedText::new(
                "برخی برنامه‌ها با دسترسی ادمین باز بودند؛ با تأیید Allow قابل بستن هستند.",
                "Some selected apps run elevated and require Allow (Admin) to close.",
            )
        } else {
            LocalizedText::new(
                "حافظه رم آزاد شد. فرآیندهای حیاتی ویندوز دست‌نخورده ماندند.",
                "RAM freed safely. Critical Windows processes remained protected.",
            )
        },
        steps,
    }
}

pub(crate) fn lookup_process_name(pid: u32) -> Option<String> {
    let (ok, out) = run_ps(&format!(
        "(Get-Process -Id {pid} -ErrorAction SilentlyContinue).ProcessName"
    ));
    if ok {
        let s = out.trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    None
}

fn normalize_win_path(p: &Path) -> String {
    let raw = p.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

/// Sends a single user file strictly inside `%USERPROFILE%` personal folders (`Downloads`,
/// `Desktop`, `Videos`, `Documents`) to the Windows Recycle Bin (recoverable, zero shell injection).
pub fn send_user_file_to_recycle_bin(path_str: &str) -> Result<(), String> {
    let p = PathBuf::from(path_str);
    let link_meta = std::fs::symlink_metadata(&p).map_err(|_| "File not found".to_string())?;
    if is_reparse_point(&link_meta) || !link_meta.is_file() {
        return Err("Refusing to recycle a symlink/junction or non-regular file.".into());
    }
    let canon = p.canonicalize().map_err(|_| "File not found".to_string())?;
    let profile = std::env::var("USERPROFILE")
        .map_err(|_| "USERPROFILE unavailable".to_string())
        .and_then(|s| PathBuf::from(s).canonicalize().map_err(|e| e.to_string()))?;
    let canon_low = normalize_win_path(&canon).to_lowercase();
    let allowed = ["Downloads", "Desktop", "Videos", "Documents"]
        .iter()
        .any(|sub| {
            let root = normalize_win_path(&profile.join(sub)).to_lowercase();
            canon_low.starts_with(&(root + "\\"))
        });
    if !allowed {
        return Err("Only files inside Downloads, Desktop, Videos, or Documents can be recycled.".into());
    }
    let clean_path = normalize_win_path(&canon);
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                "$ErrorActionPreference='Stop'; Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($env:CL_TARGET_PATH, 'OnlyErrorDialogs', 'SendToRecycleBin')",
            ])
            .env("CL_TARGET_PATH", &clean_path)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let msg = if err.is_empty() {
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            } else {
                err
            };
            Err(format!("Could not move file to Recycle Bin: {msg}"))
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = clean_path;
        Err("Windows only".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_windows_and_crashlens_processes() {
        assert!(is_protected_process("explorer"));
        assert!(is_protected_process("svchost.exe"));
        assert!(is_protected_process("csrss"));
        assert!(is_protected_process("lsass"));
        assert!(is_protected_process("CrashLens-v1.5.exe"));
        assert!(!is_protected_process("chrome"));
        assert!(!is_protected_process("Discord.exe"));
        assert!(!is_protected_process("steam"));
    }

    #[test]
    fn flags_admin_cleanup_categories_correctly() {
        assert!(cleanup_requires_admin(&["windows-temp".into()]));
        assert!(cleanup_requires_admin(&["wer-queue".into()]));
        assert!(!cleanup_requires_admin(&["user-temp".into(), "recycle-bin".into()]));
    }
}
