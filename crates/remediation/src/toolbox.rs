//! Allowlisted Safe Windows Repair Toolbox & Read-Only System Extras
//! Inspired by FixWin, Glary Utilities, Ashampoo WinOptimizer, IObit, Fortect, Stabiro, and LetRecovery.
//! Zero registry cleaners, zero third-party kernel drivers, zero console flashes (`CREATE_NO_WINDOW`).

use chrono::Utc;
use core_domain::{
    DeviceIssueEntry, FixReport, FixStepOutcome, LocalizedText, SystemExtrasReport,
};
use std::path::PathBuf;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Returns true if the allowlisted toolbox action needs Windows Administrator elevation (UAC).
pub fn toolbox_requires_admin(action_id: &str) -> bool {
    matches!(
        action_id,
        "create-restore-point" | "repair-wu-cache" | "export-drivers" | "safe-maintenance"
    )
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
            if txt.trim().is_empty() && !o.stderr.is_empty() {
                txt = String::from_utf8_lossy(&o.stderr).to_string();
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

/// Runs a single allowlisted safe toolbox repair and returns a plain-language bilingual `FixReport`.
pub fn run_toolbox_action(action_id: &str) -> FixReport {
    let now_ms = Utc::now().timestamp_millis();
    let admin = crate::is_elevated();
    let mut steps: Vec<FixStepOutcome> = Vec::new();
    let mut needs_admin = false;
    let mut reboot_recommended = false;

    let (title_fa, title_en, prob_fa, prob_en) = match action_id {
        "create-restore-point" => {
            if !admin {
                needs_admin = true;
                steps.push(admin_step(
                    "ایجاد نقطه بازگشت ویندوز (System Restore Point)",
                    "Create Windows System Restore Point",
                ));
            } else {
                let (ok, out) = run_ps(
                    "try { Enable-ComputerRestore -Drive 'C:\\' -ErrorAction SilentlyContinue; Checkpoint-Computer -Description 'CrashLens Safety Backup' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop; 'OK' } catch { $_.Exception.Message }",
                );
                let succeeded = ok && out.contains("OK");
                steps.push(FixStepOutcome {
                    label: LocalizedText::new(
                        "ایجاد نقطه بازگشت ویندوز (Restore Point)",
                        "Create System Restore Point",
                    ),
                    ok: succeeded,
                    detail: LocalizedText::new(
                        if succeeded {
                            "نقطه بازگشت ایمن با نام CrashLens Safety Backup روی درایو C: ذخیره شد.".into()
                        } else {
                            let msg: String = out.trim().chars().take(200).collect();
                            format!("ممکن است ویندوز محدودیت ۲۴ ساعته بین دو Restore Point اعمال کرده باشد: {msg}")
                        },
                        if succeeded {
                            "Saved restore point 'CrashLens Safety Backup' on C:.".into()
                        } else {
                            out.trim().chars().take(200).collect::<String>()
                        },
                    ),
                });
            }
            (
                "ایجاد نقطه بازگشت ویندوز",
                "System Restore Point",
                "تهیه نسخه ایمن از وضعیت فعلی ویندوز قبل از تعمیرات عمیق.",
                "Create a safety backup point before applying deep repairs.",
            )
        }
        "restart-explorer" => {
            let (ok, out) = run_ps(
                "Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 700; Start-Process explorer.exe; 'OK'",
            );
            steps.push(FixStepOutcome {
                label: LocalizedText::new("ری‌استارت ایمن File Explorer و Taskbar", "Restart File Explorer & Taskbar"),
                ok,
                detail: LocalizedText::new(
                    if ok { "نوار وظیفه و دسکتاپ دوباره سالم راه‌اندازی شدند." } else { out.trim() },
                    if ok { "Taskbar and desktop restarted cleanly." } else { out.trim() },
                ),
            });
            (
                "ری‌استارت File Explorer",
                "Restart File Explorer",
                "رفع فریز شدن نوار وظیفه، منوی استارت یا پنجره پوشه‌ها.",
                "Fixes frozen taskbar, Start menu, or folder windows.",
            )
        }
        "clear-icon-cache" => {
            let mut removed = 0u32;
            let _ = run_ps("Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 600");
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                let dir = PathBuf::from(local).join(r"Microsoft\Windows\Explorer");
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for e in entries.flatten() {
                        let p = e.path();
                        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                            let low = name.to_lowercase();
                            if (low.starts_with("iconcache") || low.starts_with("thumbcache"))
                                && low.ends_with(".db")
                                && std::fs::remove_file(&p).is_ok()
                            {
                                removed += 1;
                            }
                        }
                    }
                }
            }
            let (ok_exp, _) = run_ps("Start-Process explorer.exe");
            steps.push(FixStepOutcome {
                label: LocalizedText::new("پاک‌سازی کش آیکن و Thumbnail", "Clear icon & thumbnail cache"),
                ok: ok_exp,
                detail: LocalizedText::new(
                    format!("{removed} فایل کش پاک شد و Explorer دوباره باز شد تا آیکن‌ها سالم ساخته شوند."),
                    format!("Removed {removed} cache file(s) and restarted Explorer."),
                ),
            });
            (
                "ترمیم کش آیکن و Thumbnail",
                "Repair Icon & Thumbnail Cache",
                "رفع آیکن‌های سفید، خراب یا پیش‌نمایش‌های نادرست عکس و فایل.",
                "Fixes blank/corrupted icons and broken file thumbnails.",
            )
        }
        "reset-store-cache" => {
            #[cfg(target_os = "windows")]
            let res = Command::new("wsreset.exe")
                .arg("-i")
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            #[cfg(not(target_os = "windows"))]
            let res: Result<std::process::ExitStatus, std::io::Error> =
                Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Windows only"));
            let ok = res.is_ok_and(|s| s.success());
            steps.push(FixStepOutcome {
                label: LocalizedText::new("بازنشانی کش Microsoft Store (wsreset)", "Reset Microsoft Store cache (wsreset)"),
                ok,
                detail: LocalizedText::new(
                    if ok { "کش فروشگاه ویندوز ریست شد." } else { "درخواست wsreset ثبت نشد یا در حال اجرا است." },
                    if ok { "Microsoft Store cache reset cleanly." } else { "Could not complete wsreset." },
                ),
            });
            (
                "ترمیم Microsoft Store",
                "Reset Microsoft Store Cache",
                "رفع باز نشدن یا گیر کردن دانلود در فروشگاه مایکروسافت.",
                "Fixes Microsoft Store launch or download glitches.",
            )
        }
        "repair-wu-cache" => {
            if !admin {
                needs_admin = true;
                steps.push(admin_step(
                    "ترمیم کش Windows Update (SoftwareDistribution)",
                    "Repair Windows Update cache",
                ));
            } else {
                let (ok, out) = run_ps(
                    r#"$stopped = @(); try {
                      foreach ($svc in @('wuauserv','bits','cryptsvc')) {
                        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
                        if ($s -and $s.Status -eq 'Running') {
                          Stop-Service -Name $svc -Force -ErrorAction Stop
                          $stopped += $svc
                        }
                      }
                      $sd = Join-Path $env:WINDIR 'SoftwareDistribution'
                      if (Test-Path $sd) {
                        $bak = "$sd.crashlens.$(Get-Date -Format 'yyyyMMddHHmmss').bak"
                        Rename-Item -Path $sd -NewName (Split-Path $bak -Leaf) -ErrorAction Stop
                      }
                      'OK'
                    } catch { $_.Exception.Message } finally {
                      foreach ($svc in @('cryptsvc','bits','wuauserv')) {
                        Start-Service -Name $svc -ErrorAction SilentlyContinue
                      }
                    }"#,
                );
                let succeeded = ok && out.trim() == "OK";
                reboot_recommended = succeeded;
                steps.push(FixStepOutcome {
                    label: LocalizedText::new(
                        "بازسازی امن پوشه کش Windows Update",
                        "Rebuild Windows Update cache folder",
                    ),
                    ok: succeeded,
                    detail: LocalizedText::new(
                        if succeeded {
                            "کش قدیمی با پسوند .bak ذخیره شد و سرویس‌های آپدیت مجدداً راه‌اندازی شدند."
                        } else {
                            out.trim()
                        },
                        if succeeded {
                            "Old cache safely renamed to .bak and update services restarted."
                        } else {
                            out.trim()
                        },
                    ),
                });
            }
            (
                "ترمیم کش Windows Update",
                "Repair Windows Update Cache",
                "رفع گیر کردن دانلود یا خطاهای نصب آپدیت‌های ویندوز (با بکاپ .bak).",
                "Fixes stuck downloads or update errors (safe .bak rename).",
            )
        }
        "export-drivers" => {
            if !admin {
                needs_admin = true;
                steps.push(admin_step(
                    "بکاپ رسمی درایورها با pnputil",
                    "Export Windows drivers via pnputil",
                ));
            } else {
                let dir = std::env::var("LOCALAPPDATA")
                    .map(|l| PathBuf::from(l).join("CrashLens").join("DriverBackup"))
                    .unwrap_or_else(|_| std::env::temp_dir().join("CrashLensDriverBackup"));
                let _ = std::fs::create_dir_all(&dir);
                let dir_str = dir.to_string_lossy().to_string();
                let step = crate::run_hidden_cmd(
                    "pnputil.exe",
                    &["/export-driver", "*", &dir_str],
                    LocalizedText::new(
                        format!("ذخیره نسخه پشتیبان درایورها در {dir_str}"),
                        format!("Export driver packages to {dir_str}"),
                    ),
                );
                steps.push(step);
            }
            (
                "بکاپ رسمی درایورهای فعلی",
                "Backup Installed Drivers",
                "ذخیره درایورهای سالم فعلی قبل از آپدیت برای امکان بازگردانی ایمن.",
                "Saves current working driver packages for safe rollback.",
            )
        }
        "safe-maintenance" => {
            // Glary-inspired 1-Click Safe Maintenance — ZERO registry cleaners!
            steps.push(crate::clear_user_temp_stale());
            steps.push(crate::clear_gpu_shader_caches());
            steps.push(crate::run_flush_dns());
            if admin {
                steps.push(crate::clear_stale_wer_queue());
            } else {
                needs_admin = true;
                steps.push(admin_step(
                    "پاک‌سازی صف قدیمی خطاهای ویندوز (WER ReportQueue)",
                    "Clean stale WER ReportQueue entries",
                ));
            }
            (
                "نگهداری ایمن یک‌کلیکی",
                "1-Click Safe Maintenance",
                "پاک‌سازی کش موقت، کش گرافیک، DNS و صف قدیمی WER (بدون دست‌کاری رجیستری).",
                "Clears temp, shader cache, DNS, and stale WER queue (zero registry cleaners).",
            )
        }
        "open-mdsched" => {
            #[cfg(target_os = "windows")]
            let ok = Command::new("mdsched.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .is_ok();
            #[cfg(not(target_os = "windows"))]
            let ok = false;
            steps.push(FixStepOutcome {
                label: LocalizedText::new("باز کردن ابزار رسمی تست رم (mdsched.exe)", "Launch Windows Memory Diagnostic"),
                ok,
                detail: LocalizedText::new(
                    if ok { "پنجره تست رم ویندوز باز شد — با انتخاب گزینه اول، رم در ری‌استارت بعدی بررسی می‌شود." } else { "امکان باز کردن mdsched.exe وجود نداشت." },
                    if ok { "Opened Windows Memory Diagnostic dialog." } else { "Failed to launch mdsched.exe." },
                ),
            });
            (
                "تست رسمی سلامت رم",
                "Windows Memory Diagnostic",
                "بررسی سخت‌افزاری ماژول‌های رم با ابزار رسمی مایکروسافت.",
                "Hardware RAM verification using Microsoft's built-in tool.",
            )
        }
        "open-recovery-settings" => {
            let (ok, _) = run_ps("Start-Process 'ms-settings:recovery'");
            steps.push(FixStepOutcome {
                label: LocalizedText::new("باز کردن بخش Recovery / Safe Mode ویندوز", "Open Windows Recovery / Safe Mode settings"),
                ok,
                detail: LocalizedText::new(
                    "در صفحه بازشده کنار Advanced startup روی Restart now بزنید و سپس Troubleshoot → Advanced options → Startup Settings → F4 (Safe Mode).",
                    "Click Restart now next to Advanced startup → Troubleshoot → Startup Settings → F4 (Safe Mode).",
                ),
            });
            (
                "راهنمای ورود امن به Safe Mode",
                "Safe Mode Recovery Guide",
                "ورود ایمن به حالت Safe Mode بدون تغییر خطرناک تنظیمات بوت.",
                "Safe path into Windows Safe Mode without altering boot config.",
            )
        }
        _ => {
            steps.push(FixStepOutcome {
                label: LocalizedText::new("ابزار ناشناخته", "Unknown toolbox action"),
                ok: false,
                detail: LocalizedText::new(action_id, action_id),
            });
            ("ابزار ناشناخته", "Unknown Action", "", "")
        }
    };

    let ok_count = steps.iter().filter(|s| s.ok).count();
    let total = steps.len().max(1);
    let success = ok_count > 0 && !(needs_admin && !admin);

    FixReport {
        id: format!("toolbox-{now_ms}-{action_id}"),
        target_key: format!("toolbox:{action_id}"),
        incident_id: format!("toolbox-{action_id}"),
        fixed_at_ms: now_ms,
        success,
        needs_admin: needs_admin && !admin,
        reboot_recommended,
        title: LocalizedText::new(title_fa, title_en),
        problem_summary: LocalizedText::new(prob_fa, prob_en),
        actions_summary: LocalizedText::new(
            format!("{ok_count} از {total} اقدام ایمن انجام شد."),
            format!("{ok_count} of {total} safe action(s) completed."),
        ),
        verification: if needs_admin && !admin {
            LocalizedText::new(
                "برای تکمیل کامل این ابزار، دسترسی ادمین (Allow) لازم است.",
                "Administrator approval (Allow) is needed to complete this action.",
            )
        } else if success {
            LocalizedText::new(
                "اقدام با موفقیت انجام شد.",
                "Action completed successfully.",
            )
        } else {
            LocalizedText::new(
                "انجام نشد — جزئیات خطا را بالا ببینید.",
                "Did not succeed — check details above.",
            )
        },
        steps,
    }
}

fn admin_step(fa: &str, en: &str) -> FixStepOutcome {
    FixStepOutcome {
        label: LocalizedText::new(fa, en),
        ok: false,
        detail: LocalizedText::new(
            "برای اجرای این کار نیاز به دسترسی ادمین (Allow) است.",
            "Requires Administrator privileges (Allow).",
        ),
    }
}

/// Collects lightweight read-only system extras: UEFI/Legacy, BitLocker status, PageFile usage,
/// VC++ 2015–2022 runtimes (x64/x86), and non-OK PnP devices (Device Tree status).
pub fn collect_system_extras() -> SystemExtrasReport {
    let now_ms = Utc::now().timestamp_millis();
    let admin = crate::is_elevated();

    let script = r#"
      $fw = [string]$env:firmware_type
      if (-not $fw) {
        $pe = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name PEFirmwareType -ErrorAction SilentlyContinue).PEFirmwareType
        if ($pe -eq 2) { $fw = 'UEFI' } elseif ($pe -eq 1) { $fw = 'Legacy BIOS' } else { $fw = 'Unknown' }
      }
      $pf = Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object -First 1
      $vc64 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64' -ErrorAction SilentlyContinue
      $vc86 = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x86' -ErrorAction SilentlyContinue
      $blStatus = 'locked'
      try {
        $bl = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop
        $blStatus = [string]$bl.ProtectionStatus
      } catch {
        if ($_.Exception.Message -match 'Access|Administrator|denied') { $blStatus = 'locked' } else { $blStatus = 'unknown' }
      }
      $devs = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Error' -or $_.Status -eq 'Degraded' } | Select-Object -First 12 | ForEach-Object {
        @{
          name = [string]$_.FriendlyName
          cls = [string]$_.Class
          status = [string]$_.Status
          code = if ($_.Problem) { [int]$_.Problem } else { 0 }
        }
      })
      @{
        fw = $fw
        bl = $blStatus
        pf_alloc = if ($pf) { [int]$pf.AllocatedBaseSize } else { $null }
        pf_peak = if ($pf) { [int]$pf.PeakUsage } else { $null }
        vc64_ok = [bool]($vc64 -and $vc64.Installed -eq 1)
        vc64_ver = if ($vc64 -and $vc64.Version) { [string]$vc64.Version } else { '' }
        vc86_ok = [bool]($vc86 -and $vc86.Installed -eq 1)
        vc86_ver = if ($vc86 -and $vc86.Version) { [string]$vc86.Version } else { '' }
        devs = $devs
      } | ConvertTo-Json -Compress -Depth 4
    "#;

    let (ok, out) = run_ps(script);
    if !ok || out.trim().is_empty() {
        return SystemExtrasReport {
            checked_at_ms: now_ms,
            is_admin: admin,
            boot_mode: "Unknown".into(),
            bitlocker_status: "locked".into(),
            bitlocker_note: LocalizedText::new(
                "برای بررسی وضعیت BitLocker نیاز به تأیید ادمین است.",
                "Admin privileges needed to inspect BitLocker status.",
            ),
            pagefile_allocated_mb: None,
            pagefile_peak_mb: None,
            vc_x64_installed: false,
            vc_x64_version: String::new(),
            vc_x86_installed: false,
            vc_x86_version: String::new(),
            problem_devices: Vec::new(),
        };
    }

    let val: serde_json::Value = serde_json::from_str(out.trim()).unwrap_or_default();
    let bl = val["bl"].as_str().unwrap_or("unknown").to_string();
    let bl_note = if bl.eq_ignore_ascii_case("On") {
        LocalizedText::new(
            "رمزگذاری BitLocker روی درایو C: فعال است — قبل از تغییرات سنگین بوت/BIOS کلید بازیابی را ذخیره داشته باشید.",
            "BitLocker is ON for C: — keep your Recovery Key backed up before boot/BIOS changes.",
        )
    } else if bl.eq_ignore_ascii_case("Off") {
        LocalizedText::new(
            "رمزگذاری BitLocker روی درایو C: خاموش است.",
            "BitLocker protection is OFF on C:.",
        )
    } else if bl == "locked" {
        LocalizedText::new(
            "بررسی وضعیت BitLocker نیازمند دسترسی ادمین است.",
            "Administrator permission is required to read BitLocker status.",
        )
    } else {
        LocalizedText::new(
            "وضعیت BitLocker روی این سیستم گزارش نشد.",
            "BitLocker status could not be determined.",
        )
    };

    let mut problem_devices = Vec::new();
    if let Some(arr) = val["devs"].as_array() {
        for d in arr {
            problem_devices.push(DeviceIssueEntry {
                name: d["name"].as_str().unwrap_or("Unknown Device").to_string(),
                class_name: d["cls"].as_str().unwrap_or("").to_string(),
                status: d["status"].as_str().unwrap_or("Error").to_string(),
                error_code: d["code"].as_u64().unwrap_or(0) as u32,
            });
        }
    }

    SystemExtrasReport {
        checked_at_ms: now_ms,
        is_admin: admin,
        boot_mode: val["fw"].as_str().unwrap_or("Unknown").to_string(),
        bitlocker_status: bl,
        bitlocker_note: bl_note,
        pagefile_allocated_mb: val["pf_alloc"].as_u64().map(|v| v as u32),
        pagefile_peak_mb: val["pf_peak"].as_u64().map(|v| v as u32),
        vc_x64_installed: val["vc64_ok"].as_bool().unwrap_or(false),
        vc_x64_version: val["vc64_ver"].as_str().unwrap_or("").to_string(),
        vc_x86_installed: val["vc86_ok"].as_bool().unwrap_or(false),
        vc_x86_version: val["vc86_ver"].as_str().unwrap_or("").to_string(),
        problem_devices,
    }
}
