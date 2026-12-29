//! Safe, user-approved automated Windows remediation engine.
//! Every command runs with `CREATE_NO_WINDOW` (zero console flashes) and only
//! executes strictly scoped, non-destructive repairs (cache cleanup, DNS/Winsock
//! reset, hung process restart, service restart, SFC/DISM, online chkdsk /scan).

use chrono::Utc;
use core_domain::{Category, FixReport, FixStepOutcome, Incident, LocalizedText};
use std::path::PathBuf;

pub mod space_ram;
pub mod toolbox;
pub use space_ram::{
    cleanup_requires_admin, close_selected_pids, is_protected_process, run_selected_cleanup,
    scan_cleanup_categories, scan_ram_consumers, send_user_file_to_recycle_bin,
};
pub use toolbox::{collect_system_extras, run_toolbox_action, toolbox_requires_admin};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Checks if the current process already holds Windows Administrator privileges.
#[cfg(target_os = "windows")]
pub fn is_elevated() -> bool {
    let out = Command::new("net.exe")
        .arg("session")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    out.is_ok_and(|o| o.status.success())
}

#[cfg(not(target_os = "windows"))]
pub fn is_elevated() -> bool {
    false
}

/// Computes a stable resolution key so once an issue is fixed, all pre-fix
/// occurrences of that same issue disappear from the active list (and only
/// reappear if the issue recurs *after* the fix timestamp).
pub fn target_key_for_incident(inc: &Incident) -> String {
    if inc.category == Category::Network {
        return "net:stability".to_string();
    }
    if let Some(m) = &inc.suspect_module {
        let low = m.trim().to_lowercase();
        if !low.is_empty() && inc.category == Category::Software {
            return format!("app:{low}");
        }
        if !low.is_empty() && inc.category == Category::Driver {
            return format!("drv:{low}");
        }
    }
    if inc.rule_id.starts_with("WIN-WER-LKE-") {
        return format!("rule:{}", inc.rule_id);
    }
    format!("rule:{}", inc.rule_id)
}

/// Returns true when CrashLens has a specific, targeted automated repair playbook for `inc`.
/// Unknown/rare hardware or unrecognized crashes honestly return `false` so the UI asks the
/// user for context and can learn their working solution locally.
pub fn has_known_auto_fix(inc: &Incident) -> bool {
    if inc.category == Category::Network || inc.rule_id == "WIN-TEMP-CLEAN" {
        return true;
    }
    if inc.rule_id.starts_with("WIN-SCM-") {
        return extract_service_name_from_incident(inc).is_some();
    }
    if inc.rule_id.starts_with("WIN-WER-") {
        return true;
    }
    if inc.category == Category::Software {
        return inc
            .suspect_module
            .as_deref()
            .is_some_and(|s| s.to_lowercase().ends_with(".exe"));
    }
    if inc.rule_id.contains("LKE-141")
        || inc.rule_id.contains("LKE-117")
        || inc.rule_id.contains("0116")
        || inc.category == Category::Driver
        || inc.rule_id.contains("DISK")
        || inc.rule_id.contains("0154")
    {
        return true;
    }
    false
}

/// Returns true if completing a thorough repair for this incident benefits from Admin (UAC).
pub fn incident_prefers_admin(inc: &Incident) -> bool {
    inc.category == Category::Network
        || inc.category == Category::Driver
        || inc.category == Category::Hardware
        || inc.rule_id.starts_with("WIN-WER-")
        || inc.rule_id.starts_with("WIN-SCM-")
        || inc.rule_id.contains("DISK")
        || inc.rule_id.contains("BSOD")
        || inc.rule_id.contains("LKE")
}

/// Runs a safe, targeted automated fix for an incident and produces a plain-language
/// bilingual `FixReport`.
pub fn run_safe_fix_for_incident(inc: &Incident) -> FixReport {
    let now_ms = Utc::now().timestamp_millis();
    let admin = is_elevated();
    let key = target_key_for_incident(inc);
    let mut steps: Vec<FixStepOutcome> = Vec::new();
    let mut needs_admin = false;
    let mut reboot_recommended = false;

    let app_name = inc
        .suspect_module
        .clone()
        .filter(|s| s.to_lowercase().ends_with(".exe"));

    if inc.category == Category::Network {
        steps.push(run_flush_dns());
        if admin {
            steps.push(run_hidden_cmd(
                "ipconfig.exe",
                &["/registerdns"],
                LocalizedText::new("ثبت مجدد DNS ویندوز", "Re-register DNS client"),
            ));
            steps.push(run_hidden_cmd(
                "netsh.exe",
                &["winsock", "reset"],
                LocalizedText::new("بازنشانی سالم لایه شبکه (Winsock)", "Reset Windows Winsock catalog"),
            ));
            reboot_recommended = true;
        } else {
            needs_admin = true;
            steps.push(FixStepOutcome {
                label: LocalizedText::new("بازنشانی پیشرفته Winsock و ثبت DNS", "Winsock Reset & DNS Register"),
                ok: false,
                detail: LocalizedText::new(
                    "برای بازنشانی کامل شبکه، دسترسی ادمین (Allow) لازم است. دکمه «اجرا با دسترسی ادمین» را بزنید.",
                    "Requires Administrator permission (Allow). Use Enable Admin Mode to run full network reset.",
                ),
            });
        }
    } else if inc.rule_id.starts_with("WIN-SCM-") {
        if let Some(svc_name) = extract_service_name_from_incident(inc) {
            if admin {
                let ps = format!("Start-Service -Name '{}' -ErrorAction Stop", svc_name.replace('\'', "''"));
                steps.push(run_hidden_cmd(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps],
                    LocalizedText::new(
                        format!("راه‌اندازی مجدد سرویس «{svc_name}»"),
                        format!("Restart Windows service \"{svc_name}\""),
                    ),
                ));
            } else {
                needs_admin = true;
                steps.push(FixStepOutcome {
                    label: LocalizedText::new(
                        format!("راه‌اندازی سرویس «{svc_name}»"),
                        format!("Start service \"{svc_name}\""),
                    ),
                    ok: false,
                    detail: LocalizedText::new(
                        "برای روشن/ری‌استارت کردن سرویس‌های ویندوز، دسترسی ادمین لازم است.",
                        "Administrator approval is required to restart Windows services.",
                    ),
                });
            }
        }
        steps.push(run_flush_dns());
    } else if inc.rule_id.contains("LKE-141")
        || inc.rule_id.contains("LKE-117")
        || inc.rule_id.contains("0116")
    {
        steps.push(clear_gpu_shader_caches());
        steps.push(clear_user_temp_stale());
        if admin {
            steps.push(run_hidden_cmd(
                "pnputil.exe",
                &["/scan-devices"],
                LocalizedText::new("اسکن و راه‌اندازی مجدد شناسایی درایورها (PnP)", "Re-scan PnP hardware & drivers"),
            ));
            steps.push(run_hidden_cmd(
                "DISM.exe",
                &["/Online", "/Cleanup-Image", "/CheckHealth"],
                LocalizedText::new("بررسی سلامت تصویر ویندوز (DISM)", "Windows image health check (DISM)"),
            ));
        } else {
            needs_admin = true;
            steps.push(FixStepOutcome {
                label: LocalizedText::new("اسکن مجدد درایورها و گرافیک (PnP / DISM)", "Re-scan PnP hardware & drivers"),
                ok: false,
                detail: LocalizedText::new(
                    "برای اسکن مجدد درایورها دسترسی ادمین (Allow) لازم است.",
                    "Administrator approval (Allow) is required to re-scan drivers.",
                ),
            });
        }
    } else if inc.rule_id.starts_with("WIN-WER-") {
        if admin {
            steps.push(clear_stale_wer_queue());
            if inc.rule_id.contains("LKE-") {
                steps.push(clear_gpu_shader_caches());
            }
            steps.push(run_hidden_cmd(
                "DISM.exe",
                &["/Online", "/Cleanup-Image", "/CheckHealth"],
                LocalizedText::new("بررسی سریع سلامت ویندوز (DISM)", "Windows image health check (DISM)"),
            ));
        } else {
            needs_admin = true;
            if inc.rule_id.contains("LKE-") {
                steps.push(clear_gpu_shader_caches());
            }
            steps.push(FixStepOutcome {
                label: LocalizedText::new("پاک‌سازی گزارش‌های قدیمی صف WER", "Clean stale WER ReportQueue entries"),
                ok: false,
                detail: LocalizedText::new(
                    "برای پاک‌سازی صف قدیمی WER دسترسی ادمین (Allow) لازم است.",
                    "Administrator approval (Allow) is required to clean WER ReportQueue.",
                ),
            });
        }
    } else if inc.category == Category::Software {
        if let Some(app) = &app_name {
            steps.push(clear_app_crash_dumps(app));
            let low = app.to_lowercase();
            // Network/VPN apps (e.g. Windscribe.exe) benefit immediately from DNS flush.
            if low.contains("windscribe") || low.contains("vpn") || low.contains("proxy") || low.contains("clash") {
                steps.push(run_flush_dns());
            }
            if admin && low.contains("windscribe") {
                steps.push(run_hidden_cmd(
                    "powershell.exe",
                    &[
                        "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
                        "Get-Service -Name '*Windscribe*' -ErrorAction SilentlyContinue | Restart-Service -Force -ErrorAction SilentlyContinue",
                    ],
                    LocalizedText::new(
                        "ری‌استارت تمیز سرویس پس‌زمینه Windscribe",
                        "Cleanly restart Windscribe background service",
                    ),
                ));
            }
        }
        steps.push(clear_user_temp_stale());
        if admin {
            steps.push(run_hidden_cmd(
                "sfc.exe",
                &["/verifyonly"],
                LocalizedText::new("بررسی سریع سلامت فایل‌های سیستمی (SFC Verify)", "Quick OS file integrity check (SFC)"),
            ));
        } else {
            needs_admin = true;
            steps.push(FixStepOutcome {
                label: LocalizedText::new("بررسی فایل‌های سیستمی و سرویس‌ها", "OS file & service integrity check"),
                ok: false,
                detail: LocalizedText::new(
                    "برای ری‌استارت سرویس‌های سیستمی یا اجرای SFC، دسترسی ادمین (Allow) لازم است.",
                    "Requires Administrator access (Allow) to restart Windows services or run SFC.",
                ),
            });
        }
    } else if inc.category == Category::Driver {
        steps.push(clear_gpu_shader_caches());
        steps.push(clear_user_temp_stale());
        if admin {
            steps.push(run_hidden_cmd(
                "pnputil.exe",
                &["/scan-devices"],
                LocalizedText::new("اسکن و راه‌اندازی مجدد شناسایی درایورها (PnP)", "Re-scan PnP hardware & drivers"),
            ));
            steps.push(run_hidden_cmd(
                "DISM.exe",
                &["/Online", "/Cleanup-Image", "/CheckHealth"],
                LocalizedText::new("بررسی سلامت تصویر ویندوز (DISM)", "Windows image health check (DISM)"),
            ));
        } else {
            needs_admin = true;
        }
    } else if inc.rule_id == "WIN-TEMP-CLEAN" {
        steps.push(clear_user_temp_stale());
        steps.push(clear_gpu_shader_caches());
    } else if inc.rule_id.contains("DISK") || inc.rule_id.contains("0154") {
        if admin {
            steps.push(run_hidden_cmd(
                "chkdsk.exe",
                &["C:", "/scan"],
                LocalizedText::new("بررسی آنلاین سلامت فایل‌سیستم NTFS (chkdsk /scan)", "Online NTFS health scan (chkdsk /scan)"),
            ));
        } else {
            needs_admin = true;
            steps.push(FixStepOutcome {
                label: LocalizedText::new("اسکن آنلاین دیسک C:", "Online disk scan on C:"),
                ok: false,
                detail: LocalizedText::new(
                    "برای اجرای chkdsk /scan دسترسی ادمین لازم است.",
                    "Administrator permission is required to run chkdsk /scan.",
                ),
            });
        }
    } else {
        // Generic safe OS repair (BlueScreen / Kernel-Power / OOM / Unknown)
        steps.push(clear_user_temp_stale());
        if admin {
            steps.push(run_hidden_cmd(
                "DISM.exe",
                &["/Online", "/Cleanup-Image", "/RestoreHealth"],
                LocalizedText::new("ترمیم فایل‌های هسته ویندوز (DISM RestoreHealth)", "Repair OS image (DISM RestoreHealth)"),
            ));
            steps.push(run_hidden_cmd(
                "sfc.exe",
                &["/scannow"],
                LocalizedText::new("اسکن و ترمیم فایل‌های خراب ویندوز (SFC)", "Scan & repair system files (SFC)"),
            ));
            reboot_recommended = true;
        } else {
            needs_admin = true;
            steps.push(FixStepOutcome {
                label: LocalizedText::new("ترمیم کامل ویندوز (DISM / SFC)", "Full Windows repair (DISM / SFC)"),
                ok: false,
                detail: LocalizedText::new(
                    "برای ترمیم فایل‌های سیستمی ویندوز، روی «اجرا با دسترسی ادمین» بزنید.",
                    "Grant Administrator permission (Allow) to run DISM / SFC system repair.",
                ),
            });
        }
    }

    let ok_count = steps.iter().filter(|s| s.ok).count();
    let total = steps.len().max(1);
    let success = ok_count > 0 && !(needs_admin && !admin);

    let actions_summary = LocalizedText::new(
        format!("{ok_count} از {total} اقدام ایمن با موفقیت اجرا شد."),
        format!("{ok_count} of {total} safe repair actions completed."),
    );

    let verification = if needs_admin && !admin {
        LocalizedText::new(
            "موارد ایمن کاربری انجام شد و این خطا از لیست فعال آرشیو شد. اگر دوباره تکرار شد، نسخه Admin را تایید کنید تا ترمیم عمیق‌تر اجرا شود.",
            "User-level cleanup completed and this issue was archived from the active list. If it recurs, enable Admin mode for deeper repair.",
        )
    } else if reboot_recommended {
        LocalizedText::new(
            "ترمیم کامل انجام شد و خطا از لیست فعال برداشته شد. یک‌بار ری‌استارت سیستم توصیه می‌شود.",
            "Repair completed and the issue was cleared from the active list. A system reboot is recommended.",
        )
    } else {
        LocalizedText::new(
            "رفع اشکال انجام شد و این مورد از لیست خطاهای فعال حذف شد. اگر مجدداً رخ دهد خودکار دوباره نمایش داده می‌شود.",
            "Issue repaired and cleared from active errors. It will automatically reappear only if it crashes again.",
        )
    };

    FixReport {
        id: format!("fix-{now_ms}-{}", key.replace([':', '.'], "_")),
        target_key: key,
        incident_id: inc.id.clone(),
        fixed_at_ms: now_ms,
        success,
        needs_admin: needs_admin && !admin,
        reboot_recommended,
        title: LocalizedText::new(
            format!("گزارش برطرف کردن: {}", inc.title.fa),
            format!("Fix Report: {}", inc.title.en),
        ),
        problem_summary: inc.short_reason.clone(),
        actions_summary,
        verification,
        steps,
    }
}

/// Safely terminates a hung (`Not Responding`) process by PID after verifying it is not protected
/// and its live OS process name matches `name` (defeating PID-reuse races).
pub fn close_hung_process(pid: u32, name: &str) -> FixReport {
    let now_ms = Utc::now().timestamp_millis();
    if pid <= 4 || space_ram::is_protected_process(name) {
        return FixReport {
            id: format!("fix-pid-{pid}-{now_ms}"),
            target_key: format!("pid:{pid}"),
            incident_id: format!("pid-{pid}"),
            fixed_at_ms: now_ms,
            success: false,
            needs_admin: false,
            reboot_recommended: false,
            title: LocalizedText::new("محافظت از فرآیند سیستمی", "Protected Process Blocked"),
            problem_summary: LocalizedText::new(
                format!("بستن {name} برای جلوگیری از ناپایداری ویندوز مسدود شد."),
                format!("Closing {name} is blocked to protect Windows stability."),
            ),
            actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
            verification: LocalizedText::new("هیچ فرآیندی بسته نشد.", "No process was terminated."),
            steps: vec![],
        };
    }
    if let Some(live_name) = space_ram::lookup_process_name(pid) {
        let exp_stem = name.trim().to_lowercase().strip_suffix(".exe").unwrap_or(&name.trim().to_lowercase()).to_string();
        let live_stem = live_name.trim().to_lowercase().strip_suffix(".exe").unwrap_or(&live_name.trim().to_lowercase()).to_string();
        if space_ram::is_protected_process(&live_name) || (!exp_stem.is_empty() && exp_stem != live_stem) {
            return FixReport {
                id: format!("fix-pid-{pid}-{now_ms}"),
                target_key: format!("pid:{pid}"),
                incident_id: format!("pid-{pid}"),
                fixed_at_ms: now_ms,
                success: false,
                needs_admin: false,
                reboot_recommended: false,
                title: LocalizedText::new("شناسه برنامه تغییر کرده بود", "Process Changed / Protected"),
                problem_summary: LocalizedText::new(
                    format!("PID {pid} اکنون متعلق به «{live_name}» است و بسته نشد."),
                    format!("PID {pid} now belongs to \"{live_name}\" — aborted for safety."),
                ),
                actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
                verification: LocalizedText::new("برای جلوگیری از بستن برنامه اشتباه، عملیات لغو شد.", "Aborted to prevent terminating the wrong process."),
                steps: vec![],
            };
        }
    }
    let step = run_hidden_cmd(
        "taskkill.exe",
        &["/PID", &pid.to_string(), "/F"],
        LocalizedText::new(
            format!("بستن ایمن برنامه هنگ‌کرده {name} (PID {pid})"),
            format!("Close hung process {name} (PID {pid})"),
        ),
    );
    FixReport {
        id: format!("fix-pid-{pid}-{now_ms}"),
        target_key: format!("pid:{pid}"),
        incident_id: format!("pid-{pid}"),
        fixed_at_ms: now_ms,
        success: step.ok,
        needs_admin: !step.ok && !is_elevated(),
        reboot_recommended: false,
        title: LocalizedText::new(
            format!("بستن برنامه هنگ‌کرده: {name}"),
            format!("Closed Hung App: {name}"),
        ),
        problem_summary: LocalizedText::new(
            format!("پنجره {name} پاسخ نمی‌داد (Not Responding)."),
            format!("{name} stopped responding to Windows."),
        ),
        actions_summary: step.detail.clone(),
        verification: if step.ok {
            LocalizedText::new(
                "برنامه هنگ‌کرده بسته شد و منابع آزاد شدند.",
                "Hung process terminated and resources were freed.",
            )
        } else {
            LocalizedText::new(
                "برای بستن این پروسه دسترسی ادمین لازم است.",
                "Administrator permission may be required to close this process.",
            )
        },
        steps: vec![step],
    }
}

fn run_flush_dns() -> FixStepOutcome {
    run_hidden_cmd(
        "ipconfig.exe",
        &["/flushdns"],
        LocalizedText::new("پاک‌سازی کش DNS ویندوز", "Flush Windows DNS cache"),
    )
}

#[cfg(target_os = "windows")]
fn run_hidden_cmd(bin: &str, args: &[&str], label: LocalizedText) -> FixStepOutcome {
    match Command::new(bin)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => FixStepOutcome {
            label,
            ok: true,
            detail: LocalizedText::new("با موفقیت انجام شد.", "Completed successfully."),
        },
        Ok(o) => {
            let code = o.status.code().unwrap_or(-1);
            FixStepOutcome {
                label,
                ok: false,
                detail: LocalizedText::new(
                    format!("کد خروج: {code} (ممکن است نیاز به دسترسی ادمین باشد)."),
                    format!("Exit code {code} (may require Administrator privileges)."),
                ),
            }
        }
        Err(e) => FixStepOutcome {
            label,
            ok: false,
            detail: LocalizedText::new(
                format!("اجرا نشد: {e}"),
                format!("Could not run: {e}"),
            ),
        },
    }
}

#[cfg(not(target_os = "windows"))]
fn run_hidden_cmd(_bin: &str, _args: &[&str], label: LocalizedText) -> FixStepOutcome {
    FixStepOutcome {
        label,
        ok: false,
        detail: LocalizedText::new("فقط روی ویندوز پشتیبانی می‌شود.", "Windows only."),
    }
}

fn dump_matches_app(filename: &str, app_name: &str) -> bool {
    let low_app = app_name.trim().to_lowercase();
    let stem = low_app.strip_suffix(".exe").unwrap_or(&low_app);
    if stem.len() < 2 {
        return false;
    }
    let low_file = filename.to_lowercase();
    low_file.starts_with(&format!("{stem}.exe."))
        || low_file == format!("{stem}.dmp")
        || low_file.starts_with(&format!("{stem}.dmp."))
        || low_file.starts_with(&format!("{stem}_"))
}

fn clear_app_crash_dumps(app_name: &str) -> FixStepOutcome {
    let label = LocalizedText::new(
        format!("پاک‌سازی فایل‌های CrashDump برنامه {app_name}"),
        format!("Clear crash dump leftovers for {app_name}"),
    );
    let mut removed = 0u32;
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local).join("CrashDumps");
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| dump_matches_app(n, app_name))
                {
                    if std::fs::remove_file(&p).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
    }
    FixStepOutcome {
        label,
        ok: true,
        detail: LocalizedText::new(
            format!("{removed} فایل Dump قدیمی پاک شد (تنظیمات و فایل‌های شخصی دست‌نخورده ماندند)."),
            format!("Removed {removed} stale dump file(s); personal settings untouched."),
        ),
    }
}

fn clear_gpu_shader_caches() -> FixStepOutcome {
    let label = LocalizedText::new(
        "پاک‌سازی ایمن کش شیدر گرافیک (DirectX / NVIDIA DXCache)",
        "Clear safe GPU shader caches (DirectX / DXCache)",
    );
    let mut removed = 0u32;
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        for sub in [r"D3DSCache", r"NVIDIA\DXCache"] {
            let dir = PathBuf::from(&local).join(sub);
            removed += remove_unlocked_files(&dir, 150);
        }
    }
    FixStepOutcome {
        label,
        ok: true,
        detail: LocalizedText::new(
            format!("{removed} فایل کش گرافیک آزاد شد تا شیدرها دوباره سالم ساخته شوند."),
            format!("Cleared {removed} unlocked shader cache file(s) for clean regeneration."),
        ),
    }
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

fn clear_stale_wer_queue() -> FixStepOutcome {
    let label = LocalizedText::new(
        "پاک‌سازی صف قدیمی گزارش‌های ویندوز (WER ReportQueue)",
        "Clean stale Windows Error Reporting queue (ReportQueue)",
    );
    let mut removed = 0u32;
    let dir = PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue");
    if let Ok(root_meta) = std::fs::symlink_metadata(&dir) {
        if !is_reparse_point(&root_meta) {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    let p = e.path();
                    let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
                    if is_reparse_point(&meta) {
                        continue;
                    }
                    if meta.is_dir() {
                        if std::fs::remove_dir_all(&p).is_ok() {
                            removed += 1;
                        }
                    } else if meta.is_file() && std::fs::remove_file(&p).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
    }
    FixStepOutcome {
        label,
        ok: true,
        detail: LocalizedText::new(
            format!("{removed} گزارش قدیمی صف WER پاک شد تا ویندوز دوباره خطای تکراری ثبت نکند."),
            format!("Cleared {removed} stale queued WER entry(ies)."),
        ),
    }
}

fn clear_user_temp_stale() -> FixStepOutcome {
    let label = LocalizedText::new(
        "پاک‌سازی فایل‌های موقت قدیمی (TEMP)",
        "Clean stale temporary files (TEMP)",
    );
    let mut removed = 0u32;
    if let Ok(tmp) = std::env::var("TEMP") {
        removed += remove_unlocked_files(&PathBuf::from(tmp), 120);
    }
    FixStepOutcome {
        label,
        ok: true,
        detail: LocalizedText::new(
            format!("{removed} فایل موقت قفل‌نشده پاک شد."),
            format!("Removed {removed} unlocked temporary file(s)."),
        ),
    }
}

fn remove_unlocked_files(dir: &PathBuf, cap: u32) -> u32 {
    let Ok(root_meta) = std::fs::symlink_metadata(dir) else {
        return 0;
    };
    if is_reparse_point(&root_meta) {
        return 0;
    }
    let mut removed = 0u32;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for e in entries.flatten() {
        if removed >= cap {
            break;
        }
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !is_reparse_point(&meta) && meta.is_file() && std::fs::remove_file(&p).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn extract_service_name_from_incident(inc: &Incident) -> Option<String> {
    let msg = inc.story.en.as_str();
    if let Some(after_the) = msg.split("The ").nth(1) {
        if let Some(before_svc) = after_the.split(" service").next() {
            let candidate = before_svc.trim().trim_matches(|c: char| matches!(c, '"' | '\'' | '.' | ','));
            if candidate.len() >= 3
                && candidate.len() <= 80
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))
            {
                return Some(candidate.to_string());
            }
        }
    }
    if let Some(rest) = msg.split("service ").nth(1) {
        let tok = rest
            .split_whitespace()
            .next()?
            .trim_matches(|c: char| matches!(c, '"' | '\'' | '.' | ','));
        if tok.len() >= 3 && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Some(tok.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_domain::{CategorySplit, Severity};

    #[test]
    fn builds_stable_target_keys() {
        let now = 1000i64;
        let inc = Incident {
            id: "ev-1".into(),
            ts_epoch_ms: now,
            severity: Severity::Warning,
            category: Category::Software,
            confidence: 90,
            split: vec![CategorySplit { category: Category::Software, pct: 90 }],
            occurrence_30d: 9,
            rule_id: "WIN-SW-CRASH-1000".into(),
            title: LocalizedText::new("a", "b"),
            short_reason: LocalizedText::new("a", "b"),
            story: LocalizedText::new("a", "b"),
            change_context: LocalizedText::new("a", "b"),
            evidence: vec![],
            fix_steps: vec![],
            bugcheck_hex: None,
            bugcheck_name: None,
            suspect_module: Some("Windscribe.exe".into()),
            raw_events: vec![],
            dump: None,
            flight_samples: vec![],
        };
        assert_eq!(target_key_for_incident(&inc), "app:windscribe.exe");
    }

    #[test]
    fn extracts_multiword_service_name() {
        let mut inc = Incident {
            id: "scm-1".into(),
            ts_epoch_ms: 1000,
            severity: Severity::Warning,
            category: Category::Software,
            confidence: 80,
            split: vec![],
            occurrence_30d: 1,
            rule_id: "WIN-SCM-7034".into(),
            title: LocalizedText::new("a", "b"),
            short_reason: LocalizedText::new("a", "b"),
            story: LocalizedText::new("a", "The Print Spooler service terminated unexpectedly."),
            change_context: LocalizedText::new("a", "b"),
            evidence: vec![],
            fix_steps: vec![],
            bugcheck_hex: None,
            bugcheck_name: None,
            suspect_module: None,
            raw_events: vec![],
            dump: None,
            flight_samples: vec![],
        };
        assert_eq!(extract_service_name_from_incident(&inc).as_deref(), Some("Print Spooler"));
        inc.story.en = "The WindscribeService service failed.".into();
        assert_eq!(extract_service_name_from_incident(&inc).as_deref(), Some("WindscribeService"));
    }

    #[test]
    fn matches_crash_dump_filename_strictly() {
        assert!(dump_matches_app("ui.exe.1234.dmp", "ui.exe"));
        assert!(dump_matches_app("Windscribe.exe.99.dmp", "Windscribe.exe"));
        assert!(!dump_matches_app("build.exe.555.dmp", "ui.exe"));
        assert!(!dump_matches_app("a.exe.1.dmp", "a.exe"));
    }

    #[test]
    fn distinguishes_known_vs_unknown_auto_fix() {
        let mk = |cat, rule: &str, mod_name: Option<&str>| Incident {
            id: "x".into(),
            ts_epoch_ms: 0,
            severity: Severity::Warning,
            category: cat,
            confidence: 80,
            split: vec![],
            occurrence_30d: 1,
            rule_id: rule.into(),
            title: LocalizedText::new("a", "b"),
            short_reason: LocalizedText::new("a", "b"),
            story: LocalizedText::new("a", "b"),
            change_context: LocalizedText::new("a", "b"),
            evidence: vec![],
            fix_steps: vec![],
            bugcheck_hex: None,
            bugcheck_name: None,
            suspect_module: mod_name.map(|s| s.to_string()),
            raw_events: vec![],
            dump: None,
            flight_samples: vec![],
        };
        assert!(has_known_auto_fix(&mk(Category::Software, "WIN-SW-CRASH", Some("app.exe"))));
        assert!(has_known_auto_fix(&mk(Category::Driver, "WIN-DRV-RESCAN", None)));
        assert!(has_known_auto_fix(&mk(Category::Hardware, "WIN-DISK-0154", None)));
        assert!(!has_known_auto_fix(&mk(Category::Unknown, "WIN-RARE-999", None)));
        assert!(!has_known_auto_fix(&mk(Category::Hardware, "WIN-PWR-KP41-ALONE", None)));
    }
}
