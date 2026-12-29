#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ipc_client;
mod updater;

use chrono::Utc;
use core_domain::{
    AppSettings, CleanupScanReport, DiagnosticSnapshot, DiskHealthReport, FixReport,
    FixStepOutcome, Incident, InternetPulse, LargeFileEntry, LearnedSolution, LiveEventEntry,
    LiveTelemetryFrame, LocalizedText, NetProbeReport, RamScanReport, ReachabilityReport,
    ResolvedMarker, SystemExtrasReport, TracertReport,
};
use ipc::{IpcRequest, IpcResponse};
use platform_api::PlatformBundle;
use platform_windows::WindowsPlatform;
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage::{user_fallback_db_path, CrashLensStore};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Emitter, Manager, State, WindowEvent,
};

struct AppState {
    local_store: Arc<Mutex<CrashLensStore>>,
    platform: Arc<WindowsPlatform>,
}

fn log_line(msg: &str) {
    let mut path = user_fallback_db_path();
    path.set_file_name("crashlens.log");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 2 * 1024 * 1024 {
            let rotated = path.with_extension("log.old");
            let _ = std::fs::rename(&path, rotated);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(PathBuf::from(path)) {
        let _ = writeln!(f, "[{}] {}", Utc::now().to_rfc3339(), msg);
    }
}

fn attach_meta(
    mut snap: DiagnosticSnapshot,
    store: &Arc<Mutex<CrashLensStore>>,
    window_hours: u32,
) -> DiagnosticSnapshot {
    snap.window_hours = window_hours;
    snap.is_admin = remediation::is_elevated();
    if let Ok(g) = store.lock() {
        snap.resolved_markers = g.list_resolved().unwrap_or_default();
        snap.fix_reports = g.list_fix_reports(40).unwrap_or_default();
        snap.learned_solutions = g.list_learned_solutions().unwrap_or_default();
    }
    snap
}

#[tauri::command]
async fn fast_scan(
    window_hours: Option<u32>,
    state: State<'_, AppState>,
) -> Result<DiagnosticSnapshot, String> {
    let store = Arc::clone(&state.local_store);
    let platform = Arc::clone(&state.platform);
    let hours = window_hours.unwrap_or(24).clamp(1, 720);
    tauri::async_runtime::spawn_blocking(move || {
        let t0 = std::time::Instant::now();
        let svc_up = ipc_client::is_service_alive();
        let now = Utc::now().timestamp_millis();
        let bundle = platform.collect_instant_bundle(now);
        let (telemetry, db_size, burst_events, burst_seconds) = {
            let g = store.lock().unwrap_or_else(|e| e.into_inner());
            let tel = g
                .telemetry_window(now.saturating_sub(86_400_000), now, 300)
                .unwrap_or_default();
            let (be, bs) = g
                .burst_stats_since(now.saturating_sub(86_400_000))
                .unwrap_or((0, 0));
            (tel, g.db_size_bytes(), be, bs)
        };
        let snap = attach_meta(
            rules_engine::analyze_bundle(
                bundle,
                telemetry,
                db_size,
                svc_up,
                burst_events,
                burst_seconds,
            ),
            &store,
            hours,
        );
        log_line(&format!(
            "fast_scan completed in {}ms (window={}h, incidents={}, live_events={})",
            t0.elapsed().as_millis(),
            hours,
            snap.incidents.len(),
            snap.live_events.len()
        ));
        Ok(snap)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<DiagnosticSnapshot, String> {
    let store = Arc::clone(&state.local_store);
    let platform = Arc::clone(&state.platform);
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(IpcResponse::Snapshot { snapshot: Some(s) }) =
            ipc_client::send_request(&IpcRequest::GetLatestSnapshot)
        {
            return Ok(attach_meta(*s, &store, 24));
        }
        let svc_up = ipc_client::is_service_alive();
        let cached = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_snapshot()
            .unwrap_or_else(|e| {
                log_line(&format!("discarded stale cached snapshot: {e}"));
                None
            });
        if let Some(mut snap) = cached {
            snap.service_running = svc_up;
            snap.top_processes = platform.capture_live_frame(1000, false).top_processes;
            return Ok(attach_meta(snap, &store, 24));
        }
        let now = Utc::now().timestamp_millis();
        let bundle = platform.collect_instant_bundle(now);
        let snap = rules_engine::analyze_bundle(bundle, Vec::new(), 0, svc_up, 0, 0);
        Ok(attach_meta(snap, &store, 24))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn run_scan(
    window_hours: Option<u32>,
    state: State<'_, AppState>,
) -> Result<DiagnosticSnapshot, String> {
    let store = Arc::clone(&state.local_store);
    let platform = Arc::clone(&state.platform);
    let hours = window_hours.unwrap_or(24).clamp(1, 720);
    tauri::async_runtime::spawn_blocking(move || run_scan_blocking(&store, &platform, hours))
        .await
        .map_err(|e| e.to_string())?
}

fn run_scan_blocking(
    store: &Arc<Mutex<CrashLensStore>>,
    platform: &Arc<WindowsPlatform>,
    window_hours: u32,
) -> Result<DiagnosticSnapshot, String> {
    let t0 = std::time::Instant::now();
    if let Some(IpcResponse::Snapshot { snapshot: Some(s) }) =
        ipc_client::send_request(&IpcRequest::TriggerScan)
    {
        return Ok(attach_meta(*s, store, window_hours));
    }

    let svc_up = ipc_client::is_service_alive();
    let now = Utc::now().timestamp_millis();
    let since = now.saturating_sub(30 * 86_400_000);
    let bundle = platform.collect_all(since, now);

    let (telemetry, db_size, burst_events, burst_seconds) = {
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        let tel = g.telemetry_window(since, now, 10_000).unwrap_or_default();
        let (be, bs) = g
            .burst_stats_since(now.saturating_sub(86_400_000))
            .unwrap_or((0, 0));
        (tel, g.db_size_bytes(), be, bs)
    };

    let snap = attach_meta(
        rules_engine::analyze_bundle(
            bundle,
            telemetry,
            db_size,
            svc_up,
            burst_events,
            burst_seconds,
        ),
        store,
        window_hours,
    );
    if let Err(e) = store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .save_snapshot(&snap)
    {
        log_line(&format!("save_snapshot warning: {e}"));
    }
    log_line(&format!(
        "deep run_scan completed in {}ms (incidents={}, live_events={}, drivers={}, disks={})",
        t0.elapsed().as_millis(),
        snap.incidents.len(),
        snap.live_events.len(),
        snap.drivers.len(),
        snap.disks.len()
    ));
    Ok(snap)
}

fn is_safe_temp_json(p: &std::path::Path) -> bool {
    let Ok(tmp) = std::env::temp_dir().canonicalize() else {
        return false;
    };
    let parent = p.parent().and_then(|d| d.canonicalize().ok());
    let name_ok = p
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("crashlens-"));
    let not_reparse = match std::fs::symlink_metadata(p) {
        Ok(meta) => {
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::MetadataExt;
                meta.file_attributes() & 0x0400 == 0
            }
            #[cfg(not(target_os = "windows"))]
            {
                !meta.file_type().is_symlink()
            }
        }
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    parent.is_some_and(|d| d.starts_with(&tmp))
        && name_ok
        && not_reparse
        && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

/// Hidden elevated helper entrypoint: executes ONLY allowlisted CrashLens repairs
/// with zero visible window and writes the real `FixReport` JSON back to `%TEMP%`.
fn maybe_run_elevated_helper() -> bool {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--elevated-undo-net" {
        let out_path = PathBuf::from(&args[2]);
        if is_safe_temp_json(&out_path) {
            let report = network_doctor::undo_last_network_fix();
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = std::fs::write(&out_path, json);
            }
        }
        return true;
    }
    if args.len() == 4 && args[1] == "--elevated-fix-net" {
        let fix_id = &args[2];
        let out_path = PathBuf::from(&args[3]);
        if is_safe_temp_json(&out_path) {
            let report = network_doctor::apply_network_fix(fix_id);
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = std::fs::write(&out_path, json);
            }
        }
        return true;
    }
    if args.len() == 4 && args[1] == "--elevated-fix-net-batch" {
        let ids: Vec<String> = args[2]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let out_path = PathBuf::from(&args[3]);
        if is_safe_temp_json(&out_path) {
            let report = network_doctor::apply_network_fixes_batch(&ids);
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = std::fs::write(&out_path, json);
            }
        }
        return true;
    }
    if args.len() == 5 && args[1] == "--elevated-close-hung" {
        if let Ok(pid) = args[2].parse::<u32>() {
            let name = &args[3];
            let out_path = PathBuf::from(&args[4]);
            if is_safe_temp_json(&out_path) {
                let report = remediation::close_hung_process(pid, name);
                if let Ok(json) = serde_json::to_string(&report) {
                    let _ = std::fs::write(&out_path, json);
                }
            }
        }
        return true;
    }
    if args.len() == 4 && args[1] == "--elevated-fix-inc" {
        let in_path = PathBuf::from(&args[2]);
        let out_path = PathBuf::from(&args[3]);
        if is_safe_temp_json(&in_path) && is_safe_temp_json(&out_path) {
            if let Ok(raw) = std::fs::read_to_string(&in_path) {
                if let Ok(inc) = serde_json::from_str::<Incident>(&raw) {
                    let report = remediation::run_safe_fix_for_incident(&inc);
                    if let Ok(json) = serde_json::to_string(&report) {
                        let _ = std::fs::write(&out_path, json);
                    }
                }
            }
        }
        return true;
    }
    if args.len() == 3 && args[1] == "--elevated-read-smart" {
        let out_path = PathBuf::from(&args[2]);
        if is_safe_temp_json(&out_path) {
            let report = disk_doctor::collect_disk_health();
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = std::fs::write(&out_path, json);
            }
        }
        return true;
    }
    if args.len() == 4 && args[1] == "--elevated-toolbox" {
        let action_id = &args[2];
        let out_path = PathBuf::from(&args[3]);
        if is_safe_temp_json(&out_path) {
            let report = remediation::run_toolbox_action(action_id);
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = std::fs::write(&out_path, json);
            }
        }
        return true;
    }
    if args.len() == 4 && args[1] == "--elevated-disk-clean" {
        let ids: Vec<String> = args[2]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let out_path = PathBuf::from(&args[3]);
        if is_safe_temp_json(&out_path) {
            let report = remediation::run_selected_cleanup(&ids);
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = std::fs::write(&out_path, json);
            }
        }
        return true;
    }
    if args.len() == 4 && args[1] == "--elevated-close-pids" {
        let pids: Vec<u32> = args[2]
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        let out_path = PathBuf::from(&args[3]);
        if is_safe_temp_json(&out_path) {
            let report = remediation::close_selected_pids(&pids);
            if let Ok(json) = serde_json::to_string(&report) {
                let _ = std::fs::write(&out_path, json);
            }
        }
        return true;
    }
    false
}

#[cfg(target_os = "windows")]
fn run_self_elevated_raw(args_str: &str, out_path: &std::path::Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

    let exe = std::env::current_exe().ok()?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = args_str.encode_utf16().chain(Some(0)).collect();

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: params.as_ptr(),
        lpDirectory: std::ptr::null(),
        nShow: 0, // SW_HIDE — zero flashing console or extra window!
        hInstApp: std::ptr::null_mut(),
        lpIDList: std::ptr::null_mut(),
        lpClass: std::ptr::null(),
        hkeyClass: std::ptr::null_mut(),
        dwHotKey: 0,
        Anonymous: unsafe { std::mem::zeroed() },
        hProcess: std::ptr::null_mut(),
    };

    let launched = unsafe { ShellExecuteExW(&mut info) } != 0;
    if !launched || info.hProcess.is_null() {
        return None;
    }
    let waited = unsafe { WaitForSingleObject(info.hProcess, 180_000) };
    unsafe { CloseHandle(info.hProcess) };
    if waited != WAIT_OBJECT_0 {
        let _ = std::fs::remove_file(out_path);
        return None;
    }
    let raw = std::fs::read_to_string(out_path).ok();
    let _ = std::fs::remove_file(out_path);
    raw
}

#[cfg(not(target_os = "windows"))]
fn run_self_elevated_raw(_args_str: &str, _out_path: &std::path::Path) -> Option<String> {
    None
}

fn run_self_elevated(args_str: &str, out_path: &std::path::Path) -> Option<FixReport> {
    let raw = run_self_elevated_raw(args_str, out_path)?;
    serde_json::from_str::<FixReport>(&raw).ok()
}

fn spawn_elevated_read_smart() -> Option<DiskHealthReport> {
    let stamp = Utc::now().timestamp_millis();
    let out_path = std::env::temp_dir().join(format!("crashlens-smart-{stamp}.json"));
    let params = format!("--elevated-read-smart \"{}\"", out_path.display());
    let raw = run_self_elevated_raw(&params, &out_path)?;
    serde_json::from_str::<DiskHealthReport>(&raw).ok()
}

fn spawn_elevated_toolbox(action_id: &str) -> Option<FixReport> {
    let stamp = Utc::now().timestamp_millis();
    let out_path = std::env::temp_dir().join(format!("crashlens-tb-{stamp}.json"));
    let safe_id: String = action_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let params = format!("--elevated-toolbox \"{safe_id}\" \"{}\"", out_path.display());
    run_self_elevated(&params, &out_path)
}

fn spawn_elevated_disk_clean(ids: &[String]) -> Option<FixReport> {
    let stamp = Utc::now().timestamp_millis();
    let out_path = std::env::temp_dir().join(format!("crashlens-clean-{stamp}.json"));
    let safe_ids: Vec<String> = ids
        .iter()
        .take(12)
        .map(|s| s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect())
        .filter(|s: &String| !s.is_empty())
        .collect();
    let params = format!(
        "--elevated-disk-clean \"{}\" \"{}\"",
        safe_ids.join(","),
        out_path.display()
    );
    run_self_elevated(&params, &out_path)
}

fn spawn_elevated_close_pids(pids: &[u32]) -> Option<FixReport> {
    let stamp = Utc::now().timestamp_millis();
    let out_path = std::env::temp_dir().join(format!("crashlens-pids-{stamp}.json"));
    let csv = pids
        .iter()
        .take(25)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let params = format!("--elevated-close-pids \"{csv}\" \"{}\"", out_path.display());
    run_self_elevated(&params, &out_path)
}

fn spawn_elevated_fix_net(fix_id: &str) -> Option<FixReport> {
    let stamp = Utc::now().timestamp_millis();
    let out_path = std::env::temp_dir().join(format!("crashlens-netfix-{stamp}.json"));
    let safe_id: String = fix_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '_'))
        .collect();
    let params = format!("--elevated-fix-net \"{safe_id}\" \"{}\"", out_path.display());
    run_self_elevated(&params, &out_path)
}

fn spawn_elevated_fix_net_batch(fix_ids: &[String]) -> Option<FixReport> {
    let stamp = Utc::now().timestamp_millis();
    let out_path = std::env::temp_dir().join(format!("crashlens-netbatch-{stamp}.json"));
    let safe_ids: Vec<String> = fix_ids
        .iter()
        .take(8)
        .map(|id| {
            id.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '_'))
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .collect();
    let params = format!(
        "--elevated-fix-net-batch \"{}\" \"{}\"",
        safe_ids.join(","),
        out_path.display()
    );
    run_self_elevated(&params, &out_path)
}

fn spawn_elevated_close_hung(pid: u32, name: &str) -> Option<FixReport> {
    let stamp = Utc::now().timestamp_millis();
    let out_path = std::env::temp_dir().join(format!("crashlens-close-{stamp}.json"));
    let safe_name: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let params = format!(
        "--elevated-close-hung {pid} \"{safe_name}\" \"{}\"",
        out_path.display()
    );
    run_self_elevated(&params, &out_path)
}

fn spawn_elevated_fix_inc(inc: &Incident) -> Option<FixReport> {
    let stamp = Utc::now().timestamp_millis();
    let in_path = std::env::temp_dir().join(format!("crashlens-inc-in-{stamp}.json"));
    let out_path = std::env::temp_dir().join(format!("crashlens-inc-out-{stamp}.json"));
    let json = serde_json::to_string(inc).ok()?;
    std::fs::write(&in_path, json).ok()?;
    let params = format!(
        "--elevated-fix-inc \"{}\" \"{}\"",
        in_path.display(),
        out_path.display()
    );
    let res = run_self_elevated(&params, &out_path);
    let _ = std::fs::remove_file(&in_path);
    res
}

#[tauri::command]
async fn fix_incident(
    incident: Incident,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let report = if !remediation::is_elevated() && remediation::incident_prefers_admin(&incident) {
            match spawn_elevated_fix_inc(&incident) {
                Some(r) => r,
                None => FixReport {
                    id: format!("fix-cancel-{}", Utc::now().timestamp_millis()),
                    target_key: format!("rule:{}", incident.rule_id),
                    incident_id: incident.id.clone(),
                    fixed_at_ms: Utc::now().timestamp_millis(),
                    success: false,
                    needs_admin: true,
                    reboot_recommended: false,
                    title: incident.title.clone(),
                    problem_summary: incident.short_reason.clone(),
                    actions_summary: LocalizedText::new("۰ اقدام — درخواست دسترسی ادمین لغو شد.", "0 actions — UAC prompt canceled."),
                    verification: LocalizedText::new(
                        "درخواست دسترسی ادمین (Allow) لغو شد؛ تغییری اعمال نشد و خطا در لیست فعال باقی ماند.",
                        "UAC prompt was canceled or timed out; no change applied.",
                    ),
                    steps: vec![],
                },
            }
        } else {
            remediation::run_safe_fix_for_incident(&incident)
        };
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        let _ = g.save_fix_report(&report);
        // Archive pre-fix occurrences only when at least the scoped fix succeeded.
        if report.success {
            let _ = g.mark_resolved(&ResolvedMarker {
                target_key: report.target_key.clone(),
                fixed_at_ms: report.fixed_at_ms,
                label: incident.title.en.clone(),
            });
        }
        log_line(&format!(
            "fix_incident key={} success={} needs_admin={}",
            report.target_key, report.success, report.needs_admin
        ));
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn close_hung_app(
    pid: u32,
    name: String,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let mut report = remediation::close_hung_process(pid, &name);
        if !report.success && !remediation::is_elevated() {
            if let Some(elev_rep) = spawn_elevated_close_hung(pid, &name) {
                report = elev_rep;
            }
        }
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_fix_report(&report);
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn request_admin_restart(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let params: Vec<u16> = "--wait-for-restart\0".encode_utf16().collect();
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                1,
            )
        } as isize;
        if res > 32 {
            app.exit(0);
            Ok(())
        } else {
            Err("UAC elevation canceled or declined.".to_string())
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        Err("Admin restart is only supported on Windows.".to_string())
    }
}

#[tauri::command]
async fn get_live_frame(state: State<'_, AppState>) -> Result<LiveTelemetryFrame, String> {
    let platform = Arc::clone(&state.platform);
    tauri::async_runtime::spawn_blocking(move || Ok(platform.capture_live_frame(1000, false)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_live_events(
    include_info: bool,
    state: State<'_, AppState>,
) -> Result<Vec<LiveEventEntry>, String> {
    let platform = Arc::clone(&state.platform);
    tauri::async_runtime::spawn_blocking(move || {
        let since = Utc::now().timestamp_millis().saturating_sub(7 * 86_400_000);
        platform
            .query_live_events_since(since, include_info, 150)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(IpcResponse::Settings { settings }) =
            ipc_client::send_request(&IpcRequest::GetSettings)
        {
            return Ok(settings);
        }
        store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .load_settings()
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn save_settings(settings: AppSettings, state: State<'_, AppState>) -> Result<(), String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let _ = ipc_client::send_request(&IpcRequest::SaveSettings {
            settings: settings.clone(),
        });
        let now = Utc::now().timestamp_millis();
        store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_settings(&settings, now)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_internet_pulse() -> Result<InternetPulse, String> {
    tauri::async_runtime::spawn_blocking(network_doctor::quick_internet_pulse)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_reachability_check() -> Result<ReachabilityReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let t0 = std::time::Instant::now();
        let report = network_doctor::run_reachability_check();
        log_line(&format!(
            "reachability_check completed in {}ms (ip_ok={}, country={}, iran={}/{}, global={}/{})",
            t0.elapsed().as_millis(),
            report.identity.success,
            report.identity.country_code,
            report.iran_online,
            report.iran_total,
            report.global_online,
            report.global_total
        ));
        report
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_quick_tracert(target: String) -> Result<TracertReport, String> {
    tauri::async_runtime::spawn_blocking(move || network_doctor::run_quick_tracert(&target))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_dns_catalog() -> Result<Vec<core_domain::DnsProfile>, String> {
    Ok(network_doctor::iran_dns_catalog())
}

#[tauri::command]
async fn run_dns_benchmark() -> Result<core_domain::DnsBenchmarkReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let t0 = std::time::Instant::now();
        let rep = network_doctor::run_dns_benchmark();
        log_line(&format!(
            "dns_benchmark completed in {}ms (count={}, fastest={:?})",
            t0.elapsed().as_millis(),
            rep.items.len(),
            rep.fastest_id
        ));
        rep
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_mtu_discovery() -> Result<core_domain::MtuDiscoveryReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let t0 = std::time::Instant::now();
        let rep = network_doctor::run_mtu_discovery();
        log_line(&format!(
            "mtu_discovery completed in {}ms (ok={}, rec={:?})",
            t0.elapsed().as_millis(),
            rep.ok,
            rep.recommended_mtu
        ));
        rep
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_toolbox_action(
    action_id: String,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let mut canceled_uac = false;
        let mut report = if !remediation::is_elevated() && remediation::toolbox_requires_admin(&action_id) {
            match spawn_elevated_toolbox(&action_id) {
                Some(r) => r,
                None => {
                    canceled_uac = true;
                    remediation::run_toolbox_action(&action_id)
                }
            }
        } else {
            remediation::run_toolbox_action(&action_id)
        };
        if canceled_uac && !report.success {
            report.verification = LocalizedText::new(
                "درخواست دسترسی ادمین (Allow) لغو شد؛ تغییری اعمال نشد.",
                "UAC permission prompt was canceled; no change applied.",
            );
        }
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_fix_report(&report);
        log_line(&format!(
            "toolbox_action id={} success={} needs_admin={}",
            action_id, report.success, report.needs_admin
        ));
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_system_extras() -> Result<SystemExtrasReport, String> {
    tauri::async_runtime::spawn_blocking(remediation::collect_system_extras)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_disk_cleanup() -> Result<CleanupScanReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut rep = remediation::scan_cleanup_categories();
        rep.large_files = disk_doctor::find_large_user_files(300.0);
        rep
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_disk_cleanup(
    category_ids: Vec<String>,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        // Split user-scope vs admin-scope so a separate admin UAC account never cleans the wrong %TEMP%!
        let (admin_ids, user_ids): (Vec<String>, Vec<String>) = category_ids
            .iter()
            .cloned()
            .partition(|id| matches!(id.as_str(), "windows-temp" | "wer-queue" | "wu-download"));
        let report = if !admin_ids.is_empty() && !remediation::is_elevated() {
            let user_rep = if !user_ids.is_empty() {
                Some(remediation::run_selected_cleanup(&user_ids))
            } else {
                None
            };
            let elev_rep = spawn_elevated_disk_clean(&admin_ids);
            match (user_rep, elev_rep) {
                (Some(mut u), Some(a)) => {
                    u.steps.extend(a.steps);
                    u.success = u.success || a.success;
                    u.needs_admin = a.needs_admin;
                    u.actions_summary = LocalizedText::new(
                        format!("{} • {}", u.actions_summary.fa, a.actions_summary.fa),
                        format!("{} • {}", u.actions_summary.en, a.actions_summary.en),
                    );
                    u
                }
                (None, Some(a)) => a,
                (Some(mut u), None) => {
                    u.needs_admin = true;
                    u.verification = LocalizedText::new(
                        "بخش‌های کاربری آزاد شدند؛ درخواست Allow برای پوشه‌های سیستمی لغو شد.",
                        "User categories cleaned; Allow prompt for OS folders was canceled.",
                    );
                    u
                }
                (None, None) => FixReport {
                    id: format!("cleanup-cancel-{}", Utc::now().timestamp_millis()),
                    target_key: "disk:cleanup".into(),
                    incident_id: "disk-cleanup".into(),
                    fixed_at_ms: Utc::now().timestamp_millis(),
                    success: false,
                    needs_admin: true,
                    reboot_recommended: false,
                    title: LocalizedText::new("پاک‌سازی سیستمی لغو شد", "System Cleanup Canceled"),
                    problem_summary: LocalizedText::new("دسترسی ادمین تایید نشد.", "UAC prompt canceled."),
                    actions_summary: LocalizedText::new("۰ اقدام", "0 actions"),
                    verification: LocalizedText::new("تغییری در پوشه‌های سیستمی اعمال نشد.", "No OS folder changed."),
                    steps: vec![],
                },
            }
        } else {
            remediation::run_selected_cleanup(&category_ids)
        };
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_fix_report(&report);
        log_line(&format!("disk_cleanup ids={:?} success={}", category_ids, report.success));
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn scan_ram_relief() -> Result<RamScanReport, String> {
    tauri::async_runtime::spawn_blocking(|| remediation::scan_ram_consumers(28))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn close_selected_apps(
    pids: Vec<u32>,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let mut report = remediation::close_selected_pids(&pids);
        if report.needs_admin && !remediation::is_elevated() {
            if let Some(elev) = spawn_elevated_close_pids(&pids) {
                report = elev;
            }
        }
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_fix_report(&report);
        log_line(&format!("ram_relief count={} success={}", pids.len(), report.success));
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn recycle_user_file(path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || remediation::send_user_file_to_recycle_bin(&path))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_task_manager() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("taskmgr.exe")
            .creation_flags(0x0800_0000)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Windows only".into())
    }
}

#[tauri::command]
async fn find_large_files(min_mb: Option<f64>) -> Result<Vec<LargeFileEntry>, String> {
    let thr = min_mb.unwrap_or(300.0).clamp(50.0, 50_000.0);
    tauri::async_runtime::spawn_blocking(move || disk_doctor::find_large_user_files(thr))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn reveal_in_explorer(path: String) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let p = PathBuf::from(&path);
        let Ok(link_meta) = std::fs::symlink_metadata(&p) else {
            return Err("File not found".into());
        };
        {
            use std::os::windows::fs::MetadataExt;
            if link_meta.file_attributes() & 0x0400 != 0 {
                return Err("Refusing to open a symlink or junction.".into());
            }
        }
        let Ok(canon) = p.canonicalize() else {
            return Err("File not found".into());
        };
        let Ok(profile) = std::env::var("USERPROFILE").and_then(|s| PathBuf::from(s).canonicalize().map_err(|_| std::env::VarError::NotPresent)) else {
            return Err("Profile unavailable".into());
        };
        let norm = |q: &std::path::Path| -> String {
            let s = q.to_string_lossy();
            if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
                format!(r"\\{r}")
            } else if let Some(r) = s.strip_prefix(r"\\?\") {
                r.to_string()
            } else {
                s.to_string()
            }
        };
        let canon_str = norm(&canon);
        let canon_low = canon_str.to_lowercase();
        let allowed = ["Downloads", "Desktop", "Videos", "Documents"]
            .iter()
            .any(|sub| {
                let root = norm(&profile.join(sub)).to_lowercase();
                canon_low.starts_with(&(root + "\\"))
            });
        if !allowed || canon_str.contains('"') {
            return Err("Only files inside Downloads, Desktop, Videos, or Documents can be opened.".into());
        }
        std::process::Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{canon_str}\""))
            .creation_flags(0x0800_0000)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        Err("Windows only".into())
    }
}

fn has_any_smart(report: &DiskHealthReport) -> bool {
    report
        .drives
        .iter()
        .any(|d| d.health_pct.is_some() || d.temp_c.is_some() || !d.attributes.is_empty())
}

fn merge_cached_smart(mut live: DiskHealthReport, cached: &DiskHealthReport) -> DiskHealthReport {
    let mut merged_any = false;
    for drv in &mut live.drives {
        if drv.health_pct.is_some() || drv.temp_c.is_some() {
            continue;
        }
        let drv_serial = drv.serial.trim();
        let hit = cached.drives.iter().find(|c| {
            let cs = c.serial.trim();
            if !drv_serial.is_empty() && !cs.is_empty() {
                cs.eq_ignore_ascii_case(drv_serial)
            } else {
                c.device_id == drv.device_id && c.model == drv.model
            }
        });
        if let Some(cd) = hit {
            if cd.health_pct.is_some() || cd.temp_c.is_some() || !cd.attributes.is_empty() {
                drv.verdict = cd.verdict.clone();
                drv.health_pct = cd.health_pct;
                drv.temp_c = cd.temp_c;
                drv.available_spare_pct = cd.available_spare_pct;
                drv.spare_threshold_pct = cd.spare_threshold_pct;
                drv.power_on_hours = cd.power_on_hours;
                drv.power_cycles = cd.power_cycles;
                drv.unsafe_shutdowns = cd.unsafe_shutdowns;
                drv.total_reads_gb = cd.total_reads_gb;
                drv.total_writes_gb = cd.total_writes_gb;
                drv.media_errors = cd.media_errors;
                drv.error_log_entries = cd.error_log_entries;
                drv.warning_temp_min = cd.warning_temp_min;
                drv.critical_temp_min = cd.critical_temp_min;
                drv.critical_warning = cd.critical_warning;
                drv.attributes = cd.attributes.clone();
                drv.source_note = format!("{} (Cached)", cd.source_note);
                drv.needs_admin_for_smart = true;
                merged_any = true;
            }
        }
    }
    if merged_any {
        live.used_cache = true;
        live.checked_at_ms = cached.checked_at_ms;
    }
    live
}

#[tauri::command]
async fn get_disk_health(state: State<'_, AppState>) -> Result<DiskHealthReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let t0 = std::time::Instant::now();
        let report = disk_doctor::collect_disk_health();
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        let cached_opt = g.load_disk_report().ok().flatten();
        let final_rep = match (&cached_opt, has_any_smart(&report)) {
            (Some(cached), true) => {
                // Merge per-drive so refreshing one SATA drive never wipes another locked NVMe drive's cache!
                let merged = merge_cached_smart(report.clone(), cached);
                let _ = g.save_disk_report(&merged, Utc::now().timestamp_millis());
                merged
            }
            (None, true) => {
                let _ = g.save_disk_report(&report, Utc::now().timestamp_millis());
                report
            }
            (Some(cached), false) => merge_cached_smart(report, cached),
            (None, false) => report,
        };
        log_line(&format!(
            "get_disk_health completed in {}ms (admin={}, cache={}, drives={}, parts={})",
            t0.elapsed().as_millis(),
            final_rep.is_admin,
            final_rep.used_cache,
            final_rep.drives.len(),
            final_rep.partitions.len()
        ));
        Ok(final_rep)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn read_full_smart(state: State<'_, AppState>) -> Result<DiskHealthReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let report = if remediation::is_elevated() {
            disk_doctor::collect_disk_health()
        } else {
            match spawn_elevated_read_smart() {
                Some(elev_rep) => elev_rep,
                None => {
                    let live = disk_doctor::collect_disk_health();
                    let g = store.lock().unwrap_or_else(|e| e.into_inner());
                    return Ok(match g.load_disk_report().ok().flatten() {
                        Some(cached) => merge_cached_smart(live, &cached),
                        None => live,
                    });
                }
            }
        };
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        if has_any_smart(&report) {
            let _ = g.save_disk_report(&report, Utc::now().timestamp_millis());
        }
        log_line(&format!(
            "read_full_smart completed (admin={}, drives={}, smart_ok={})",
            report.is_admin,
            report.drives.len(),
            has_any_smart(&report)
        ));
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn run_network_probe() -> Result<NetProbeReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let t0 = std::time::Instant::now();
        let report = network_doctor::run_full_probe();
        log_line(&format!(
            "network_probe completed in {}ms (open={}, latency={:?}, findings={})",
            t0.elapsed().as_millis(),
            report.internet_open,
            report.latency_ms,
            report.findings.len()
        ));
        report
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_network_fix(
    fix_id: String,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let mut canceled_uac = false;
        let report = if !remediation::is_elevated() && network_doctor::fix_requires_admin(&fix_id) {
            match spawn_elevated_fix_net(&fix_id) {
                Some(r) => r,
                None => {
                    canceled_uac = true;
                    network_doctor::apply_network_fix(&fix_id)
                }
            }
        } else {
            network_doctor::apply_network_fix(&fix_id)
        };
        let mut final_report = report;
        if canceled_uac && !final_report.success {
            final_report.verification = core_domain::LocalizedText::new(
                "درخواست دسترسی ادمین (Allow) لغو شد یا تأیید نشد؛ تغییر اعمال نشد.",
                "UAC permission prompt was canceled or declined; no system change was applied.",
            );
        }
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_fix_report(&final_report);
        log_line(&format!(
            "network_fix id={} success={} needs_admin={} canceled={}",
            fix_id, final_report.success, final_report.needs_admin, canceled_uac
        ));
        final_report
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_network_fix_batch(
    fix_ids: Vec<String>,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let needs_admin = fix_ids.iter().any(|id| network_doctor::fix_requires_admin(id));
        let mut canceled_uac = false;
        let mut report = if !remediation::is_elevated() && needs_admin {
            match spawn_elevated_fix_net_batch(&fix_ids) {
                Some(r) => r,
                None => {
                    canceled_uac = true;
                    network_doctor::apply_network_fixes_batch(&fix_ids)
                }
            }
        } else {
            network_doctor::apply_network_fixes_batch(&fix_ids)
        };
        if canceled_uac && !report.success {
            report.verification = core_domain::LocalizedText::new(
                "درخواست دسترسی ادمین (Allow) لغو شد؛ اصلاحات نیازمند ادمین اجرا نشدند.",
                "UAC prompt was canceled; elevated repairs were not executed.",
            );
        }
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_fix_report(&report);
        log_line(&format!(
            "network_fix_batch count={} success={} canceled={}",
            fix_ids.len(),
            report.success,
            canceled_uac
        ));
        report
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn unresolve_issue(
    target_key: Option<String>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        match target_key {
            Some(key) => g.unresolve(&key).map_err(|e| e.to_string()),
            None => g.clear_resolved().map_err(|e| e.to_string()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn record_guided_resolution(
    target_key: String,
    incident_id: String,
    title_fa: String,
    title_en: String,
    problem_fa: String,
    problem_en: String,
    steps_done: Vec<String>,
    note: String,
    resolved: bool,
    used_learned: bool,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let now_ms = Utc::now().timestamp_millis();
        let outcomes: Vec<FixStepOutcome> = steps_done
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| FixStepOutcome {
                label: LocalizedText::new(s.trim(), s.trim()),
                ok: resolved,
                detail: LocalizedText::new(
                    if resolved { "توسط شما انجام و تأیید شد." } else { "انجام شد، اما مشکل هنوز باقی است." },
                    if resolved { "Completed & confirmed by you." } else { "Tried, issue still present." },
                ),
            })
            .collect();
        let cnt = outcomes.len();
        let report = FixReport {
            id: format!("guided-{now_ms}-{}", target_key.replace([':', '.'], "_")),
            target_key: target_key.clone(),
            incident_id,
            fixed_at_ms: now_ms,
            success: resolved,
            needs_admin: false,
            reboot_recommended: false,
            title: LocalizedText::new(
                format!("گزارش حل مرحله‌به‌مرحله: {title_fa}"),
                format!("Guided Fix Report: {title_en}"),
            ),
            problem_summary: LocalizedText::new(problem_fa, problem_en),
            actions_summary: LocalizedText::new(
                format!("{cnt} مرحله با همراهی شما انجام شد."),
                format!("{cnt} guided step(s) completed with you."),
            ),
            verification: if resolved {
                let extra = if note.trim().is_empty() {
                    String::new()
                } else {
                    format!(" | یادداشت شما: {}", note.trim())
                };
                LocalizedText::new(
                    format!("شما تأیید کردید مشکل برطرف شده و از لیست فعال حذف شد.{extra}"),
                    format!("You confirmed this issue is resolved and it was archived from active issues.{}", if note.trim().is_empty() { String::new() } else { format!(" | Note: {}", note.trim()) }),
                )
            } else {
                LocalizedText::new(
                    "مراحل انجام شد اما مشکل هنوز باقی است؛ می‌توانید رفع خودکار یا ثبت راه‌حل شخصی را امتحان کنید.",
                    "Steps tried, yet the issue persists — try Auto-Fix or teach CrashLens what works.",
                )
            },
            steps: outcomes,
        };
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        let _ = g.save_fix_report(&report);
        if resolved {
            let _ = g.mark_resolved(&ResolvedMarker {
                target_key: target_key.clone(),
                fixed_at_ms: now_ms,
                label: title_en,
            });
            if used_learned {
                let _ = g.increment_learned_use(&target_key);
            }
        }
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn save_learned_solution(
    solution: LearnedSolution,
    incident_id: String,
    mark_as_resolved: bool,
    state: State<'_, AppState>,
) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let now_ms = Utc::now().timestamp_millis();
        let mut sol = solution;
        sol.saved_at_ms = now_ms;
        if sol.times_used == 0 {
            sol.times_used = 1;
        }
        let outcomes: Vec<FixStepOutcome> = sol
            .steps
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| FixStepOutcome {
                label: LocalizedText::new(s.trim(), s.trim()),
                ok: mark_as_resolved,
                detail: LocalizedText::new(
                    "در حافظه محلی CrashLens یادگرفته شد.",
                    "Saved to CrashLens local playbook.",
                ),
            })
            .collect();
        let report = FixReport {
            id: format!("learned-{now_ms}-{}", sol.target_key.replace([':', '.'], "_")),
            target_key: sol.target_key.clone(),
            incident_id,
            fixed_at_ms: now_ms,
            success: mark_as_resolved,
            needs_admin: false,
            reboot_recommended: false,
            title: LocalizedText::new(
                format!("راه‌حل جدید یادگرفته شد: {}", sol.problem_title),
                format!("Learned Solution Saved: {}", sol.problem_title),
            ),
            problem_summary: LocalizedText::new(
                if sol.user_context.trim().is_empty() {
                    "راه‌حل و تجربه ثبت‌شده توسط کاربر".into()
                } else {
                    sol.user_context.trim().to_string()
                },
                if sol.user_context.trim().is_empty() {
                    "User-provided solution & context".into()
                } else {
                    sol.user_context.trim().to_string()
                },
            ),
            actions_summary: LocalizedText::new(
                format!("{} مرحله در دانش‌نامه محلی ذخیره شد.", outcomes.len().max(1)),
                format!("Saved {} step(s) to local playbook.", outcomes.len().max(1)),
            ),
            verification: LocalizedText::new(
                "ممنون! این راه‌حل روی سیستم خودتان ذخیره شد تا دفعه بعد اگر همین مشکل تکرار شد دقیقاً مرحله‌به‌مرحله آن را یادآوری کنم.",
                "Thanks! Saved locally so next time this issue appears, CrashLens can guide you through your proven solution.",
            ),
            steps: outcomes,
        };
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        g.save_learned_solution(&sol).map_err(|e| e.to_string())?;
        let _ = g.save_fix_report(&report);
        if mark_as_resolved {
            let _ = g.mark_resolved(&ResolvedMarker {
                target_key: sol.target_key.clone(),
                fixed_at_ms: now_ms,
                label: sol.problem_title.clone(),
            });
        }
        log_line(&format!("learned_solution saved key={} resolved={}", sol.target_key, mark_as_resolved));
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn list_learned_solutions(state: State<'_, AppState>) -> Result<Vec<LearnedSolution>, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list_learned_solutions()
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn delete_learned_solution(
    target_key: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .delete_learned_solution(&target_key)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn undo_network_fix(state: State<'_, AppState>) -> Result<FixReport, String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let report = if !remediation::is_elevated() && network_doctor::undo_requires_admin() {
            let stamp = Utc::now().timestamp_millis();
            let out_path = std::env::temp_dir().join(format!("crashlens-undo-{stamp}.json"));
            let args = format!("--elevated-undo-net \"{}\"", out_path.to_string_lossy());
            match run_self_elevated(&args, &out_path) {
                Some(r) => r,
                None => FixReport {
                    id: format!("netundo-cancel-{stamp}"),
                    target_key: "net:undo".into(),
                    incident_id: "net-undo".into(),
                    fixed_at_ms: stamp,
                    success: false,
                    needs_admin: true,
                    reboot_recommended: false,
                    title: LocalizedText::new("بازگردانی تنظیمات شبکه لغو شد", "Network Undo Canceled"),
                    problem_summary: LocalizedText::new("دسترسی ادمین تایید نشد.", "UAC prompt canceled."),
                    actions_summary: LocalizedText::new("بکاپ قبلی دست‌نخورده باقی ماند.", "Undo backup preserved safely."),
                    verification: LocalizedText::new("برای بازگردانی تغییرات سیستمی، تأیید Allow لازم است.", "Allow (Admin) is required to restore OS network settings."),
                    steps: vec![],
                },
            }
        } else {
            network_doctor::undo_last_network_fix()
        };
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_fix_report(&report);
        report
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_mini_monitor(app: tauri::AppHandle) -> Result<bool, String> {
    let Some(win) = app.get_webview_window("mini") else {
        return Err("Mini monitor window not available".into());
    };
    let visible = win.is_visible().unwrap_or(false);
    if visible {
        let _ = win.hide();
        Ok(false)
    } else {
        let _ = win.show();
        let _ = win.set_focus();
        Ok(true)
    }
}

#[tauri::command]
async fn show_main_window(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.set_focus();
    }
    Ok(())
}

#[tauri::command]
async fn clear_history(state: State<'_, AppState>) -> Result<(), String> {
    let store = Arc::clone(&state.local_store);
    tauri::async_runtime::spawn_blocking(move || {
        let _ = ipc_client::send_request(&IpcRequest::ClearHistory);
        store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_history()
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn check_for_update() -> Result<updater::UpdateCheckResult, String> {
    tauri::async_runtime::spawn_blocking(updater::check_for_update_blocking)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn open_update_url(url: String) -> Result<(), String> {
    updater::open_release_page(&url)
}

fn spawn_live_watchers(app: tauri::AppHandle, platform: Arc<WindowsPlatform>, store: Arc<Mutex<CrashLensStore>>) {
    // 1-second native telemetry push (persist to SQLite every 5s to keep WAL lean!).
    let app_t = app.clone();
    let app_n = app.clone();
    let plat_t = Arc::clone(&platform);
    let store_t = Arc::clone(&store);
    std::thread::spawn(move || {
        let _ = plat_t.capture_live_frame(1000, false);
        let mut tick: u32 = 0;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            tick = tick.wrapping_add(1);
            let frame = plat_t.capture_live_frame(1000, false);
            if tick % 5 == 0 {
                let _ = store_t
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert_telemetry(&frame.sample);
            }
            let _ = app_t.emit("live-telemetry", &frame);
        }
    });

    // 10-second silent live event watcher (detects every new Warning/Error/Critical/WER event with ~0% avg CPU!).
    std::thread::spawn(move || {
        let mut seen: HashSet<String> = HashSet::new();
        let mut cursor_ms = Utc::now().timestamp_millis().saturating_sub(15 * 60_000);
        let mut tick_count: u32 = 0;
        loop {
            std::thread::sleep(Duration::from_secs(10));
            tick_count = tick_count.wrapping_add(1);
            if let Ok(events) = platform.query_live_events_since(cursor_ms, false, 40) {
                let mut fresh = Vec::new();
                for ev in events {
                    if ev.ts_epoch_ms > cursor_ms {
                        cursor_ms = ev.ts_epoch_ms;
                    }
                    if seen.insert(ev.id.clone()) {
                        fresh.push(ev);
                    }
                }
                if !fresh.is_empty() {
                    let _ = app.emit("live-events", &fresh);
                }
                if seen.len() > 2000 {
                    seen.clear();
                }
            }
            // Enforce hybrid retention every 10 minutes on fallback user DB.
            if tick_count % 60 == 0 {
                let g = store.lock().unwrap_or_else(|e| e.into_inner());
                let st = g.load_settings().unwrap_or_default();
                let _ = g.enforce_retention(&st.retention, Utc::now().timestamp_millis());
            }
        }
    });

    // 15-second lightweight internet pulse check + read-only service alerts poll.
    let mut net_ticks: u32 = 0;
    std::thread::spawn(move || loop {
        let pulse = network_doctor::quick_internet_pulse();
        let _ = app_n.emit("internet-pulse", &pulse);
        net_ticks = net_ticks.wrapping_add(1);
        if net_ticks % 2 == 0 {
            if let Some(IpcResponse::Alerts { alerts }) =
                ipc_client::send_request(&IpcRequest::PopPendingAlerts)
            {
                if !alerts.is_empty() {
                    let _ = app_n.emit("service-alerts", &alerts);
                }
            }
        }
        std::thread::sleep(Duration::from_secs(15));
    });
}

#[cfg(target_os = "windows")]
struct SingleInstanceGuard(*mut core::ffi::c_void);

#[cfg(target_os = "windows")]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

#[cfg(target_os = "windows")]
fn acquire_single_instance_mutex(wait_for_restart: bool) -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\CrashLensDesktopSingleInstance\0".encode_utf16().collect();
    let max_tries = if wait_for_restart { 30 } else { 1 };
    for attempt in 0..max_tries {
        let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if h.is_null() {
            return None;
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(h) };
            if attempt + 1 < max_tries {
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
            return Some(SingleInstanceGuard(std::ptr::null_mut()));
        }
        return Some(SingleInstanceGuard(h));
    }
    None
}

#[cfg(not(target_os = "windows"))]
struct SingleInstanceGuard(*mut core::ffi::c_void);

#[cfg(not(target_os = "windows"))]
fn acquire_single_instance_mutex(_wait_for_restart: bool) -> Option<SingleInstanceGuard> {
    None
}

fn main() {
    if maybe_run_elevated_helper() {
        return;
    }
    let wait_restart = std::env::args().any(|a| a == "--wait-for-restart");
    let _instance_guard = acquire_single_instance_mutex(wait_restart);
    if let Some(ref g) = _instance_guard {
        if g.0.is_null() {
            log_line("CrashLens already running — exiting duplicate launch");
            return;
        }
    }
    std::panic::set_hook(Box::new(|info| {
        log_line(&format!("PANIC: {info}"));
    }));
    log_line("CrashLens v1.7.0 starting");

    let store = CrashLensStore::open(user_fallback_db_path())
        .or_else(|e| {
            log_line(&format!("fallback db open failed ({e}), using in-memory store"));
            CrashLensStore::open_in_memory()
        })
        .expect("initialize CrashLens SQLite store");

    let state = AppState {
        local_store: Arc::new(Mutex::new(store)),
        platform: Arc::new(WindowsPlatform::new()),
    };

    let plat_bg = Arc::clone(&state.platform);
    let store_bg = Arc::clone(&state.local_store);

    tauri::Builder::default()
        .manage(state)
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .setup(move |app| {
            let open_item = MenuItem::with_id(app, "open", "Open CrashLens", true, None::<&str>)?;
            let mini_item = MenuItem::with_id(app, "mini", "Toggle Floating HUD", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit CrashLens", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &mini_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("CrashLens v1.7 — System, Disk & Iran Internet Doctor")
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "open" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "mini" => {
                        if let Some(w) = app.get_webview_window("mini") {
                            if w.is_visible().unwrap_or(false) {
                                let _ = w.hide();
                            } else {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            tray_builder.build(app)?;

            spawn_live_watchers(app.handle().clone(), plat_bg, store_bg);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            fast_scan,
            get_snapshot,
            run_scan,
            fix_incident,
            close_hung_app,
            request_admin_restart,
            get_live_frame,
            get_live_events,
            get_settings,
            save_settings,
            clear_history,
            get_internet_pulse,
            run_reachability_check,
            run_quick_tracert,
            get_dns_catalog,
            run_dns_benchmark,
            run_mtu_discovery,
            run_toolbox_action,
            get_system_extras,
            find_large_files,
            reveal_in_explorer,
            scan_disk_cleanup,
            run_disk_cleanup,
            scan_ram_relief,
            close_selected_apps,
            recycle_user_file,
            open_task_manager,
            get_disk_health,
            read_full_smart,
            run_network_probe,
            apply_network_fix,
            apply_network_fix_batch,
            undo_network_fix,
            unresolve_issue,
            record_guided_resolution,
            save_learned_solution,
            list_learned_solutions,
            delete_learned_solution,
            toggle_mini_monitor,
            show_main_window,
            check_for_update,
            open_update_url
        ])
        .run(tauri::generate_context!())
        .expect("error while running CrashLens desktop");
}

#[cfg(test)]
mod tests {
    use super::is_safe_temp_json;

    #[test]
    fn validates_safe_temp_json_paths() {
        let ok_path = std::env::temp_dir().join("crashlens-test.json");
        assert!(is_safe_temp_json(&ok_path));
        let bad_ext = std::env::temp_dir().join("crashlens-test.exe");
        assert!(!is_safe_temp_json(&bad_ext));
        let outside = std::path::PathBuf::from(r"C:\Windows\System32\evil.json");
        assert!(!is_safe_temp_json(&outside));
    }
}
