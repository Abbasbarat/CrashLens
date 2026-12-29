mod ipc_handler;
mod pipe_server;

use chrono::Utc;
use core_domain::{LocalizedText, PendingAlert, Severity};
use platform_api::{HardwareProbe, PlatformBundle, SystemProbe};
use platform_windows::WindowsPlatform;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use storage::{default_db_path, CrashLensStore};
use tracing::{error, info, warn};

const NORMAL_INTERVAL_MS: u32 = 5_000;
const BURST_INTERVAL_MS: u32 = 1_000;
const RETENTION_CHECK_EVERY_SEC: u64 = 3600;
const THIRTY_DAYS_MS: i64 = 30 * 86_400_000;
const ONE_DAY_MS: i64 = 86_400_000;
const SERVICE_NAME: &str = "CrashLensService";

#[cfg(target_os = "windows")]
windows_service::define_windows_service!(ffi_service_main, windows_service_entry);

fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--run-once") {
        let store = open_store();
        let platform = Arc::new(WindowsPlatform::new());
        match run_full_scan(&platform, &store) {
            Ok(snap) => match serde_json::to_string_pretty(&snap) {
                Ok(json) => println!("{json}"),
                Err(e) => {
                    error!("Failed to serialize snapshot JSON: {e}");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                error!("One-shot scan failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    #[cfg(target_os = "windows")]
    if args.iter().any(|a| a == "--service") {
        if let Err(e) =
            windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        {
            error!("SCM service_dispatcher::start failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    // Foreground console mode (with graceful Ctrl+C shutdown).
    let running = Arc::new(AtomicBool::new(true));
    let r_ctrl = Arc::clone(&running);
    let _ = ctrlc::set_handler(move || {
        r_ctrl.store(false, Ordering::SeqCst);
    });
    run_daemon_loop(running);
}

#[cfg(target_os = "windows")]
fn windows_service_entry(_arguments: Vec<std::ffi::OsString>) {
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let running = Arc::new(AtomicBool::new(true));
    let r_stop = Arc::clone(&running);
    let status_handle =
        match service_control_handler::register(SERVICE_NAME, move |control_event| match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                r_stop.store(false, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) {
            Ok(h) => h,
            Err(e) => {
                error!("Failed to register SCM handler: {e}");
                return;
            }
        };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    run_daemon_loop(running);

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

fn open_store() -> Arc<Mutex<CrashLensStore>> {
    let db_path = default_db_path();
    info!(?db_path, "Opening CrashLens SQLite database");
    match CrashLensStore::open(&db_path) {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(e) => {
            error!("Failed to open SQLite database: {e}");
            std::process::exit(1);
        }
    }
}

fn run_daemon_loop(running: Arc<AtomicBool>) {
    let store = open_store();
    let platform = Arc::new(WindowsPlatform::new());
    let started_at_ms = Utc::now().timestamp_millis();
    let current_interval_ms = Arc::new(AtomicU32::new(NORMAL_INTERVAL_MS));

    // Spawn read-only Named Pipe IPC server (fixing B2).
    pipe_server::spawn_pipe_server(
        Arc::clone(&platform),
        Arc::clone(&store),
        Arc::clone(&running),
        started_at_ms,
        Arc::clone(&current_interval_ms),
    );

    // Boot watchdog: run initial scan on first launch OR after reboot.
    if let Ok(sys) = platform.system_summary() {
        let now = Utc::now().timestamp_millis();
        let prev_boot = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .load_boot_cursor()
            .ok()
            .flatten();
        if prev_boot.is_none() || prev_boot.is_some_and(|p| p != sys.last_boot_ms) {
            info!("Running initial / post-boot correlation scan");
            let _ = run_full_scan(&platform, &store);
        }
        let _ = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save_boot_cursor(sys.last_boot_ms, now);
    }

    let mut last_retention_check = Utc::now().timestamp();
    info!("Adaptive native Flight Recorder active (5s normal -> 1s burst)");

    while running.load(Ordering::Relaxed) {
        let interval = current_interval_ms.load(Ordering::Relaxed);
        let settings = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .load_settings()
            .unwrap_or_default();

        let sample = platform.sample_telemetry(interval, interval == BURST_INTERVAL_MS);
        let burst = sample.should_burst(settings.notifications.gpu_temp_threshold_c);
        let next_interval = if burst {
            BURST_INTERVAL_MS
        } else {
            NORMAL_INTERVAL_MS
        };
        current_interval_ms.store(next_interval, Ordering::Relaxed);

        {
            let guard = store.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = guard.insert_telemetry(&sample) {
                warn!("Telemetry insert warning: {e}");
            }

            if settings.notifications.on_high_temp {
                if let Some(t) = sample.gpu_temp_c {
                    if t >= settings.notifications.gpu_temp_threshold_c {
                        let bucket = sample.ts_epoch_ms / (15 * 60_000);
                        let _ = guard.enqueue_alert(&PendingAlert {
                            id: format!("alert-gpu-temp-{bucket}"),
                            incident_id: None,
                            severity: Severity::Warning,
                            created_at_ms: sample.ts_epoch_ms,
                            title: LocalizedText::new(
                                "هشدار دمای بالای کارت گرافیک",
                                "High GPU Temperature Warning",
                            ),
                            body: LocalizedText::new(
                                format!("دمای GPU به {t:.0}°C رسید؛ نرخ ثبت به هر ۱ ثانیه تغییر کرد."),
                                format!("GPU reached {t:.0}°C; Flight Recorder switched to 1s sampling."),
                            ),
                        });
                    }
                }
            }
        }

        let now_sec = Utc::now().timestamp();
        if now_sec - last_retention_check >= RETENTION_CHECK_EVERY_SEC as i64 {
            last_retention_check = now_sec;
            let guard = store.lock().unwrap_or_else(|e| e.into_inner());
            match guard.enforce_retention(&settings.retention, now_sec * 1000) {
                Ok(n) if n > 0 => info!(removed = n, "Retention policy pruned old rows"),
                Ok(_) => {}
                Err(e) => warn!("Retention warning: {e}"),
            }
        }

        // Sleep in short slices so SCM Stop / Ctrl+C exits quickly.
        let mut waited = 0u32;
        while waited < next_interval && running.load(Ordering::Relaxed) {
            let chunk = (next_interval - waited).min(250);
            thread::sleep(Duration::from_millis(chunk as u64));
            waited += chunk;
        }
    }
    info!("CrashLens service stopped cleanly.");
}

/// Runs a complete read-only 6-scope scan, correlates via offline rules, saves snapshot,
/// and queues smart notifications (fixing B19: no premature break on recurring alerts).
pub fn run_full_scan(
    platform: &WindowsPlatform,
    store: &Arc<Mutex<CrashLensStore>>,
) -> Result<core_domain::DiagnosticSnapshot, String> {
    let now = Utc::now().timestamp_millis();
    let since = now.saturating_sub(THIRTY_DAYS_MS);
    let bundle = platform.collect_all(since, now);

    let (telemetry, db_size, burst_events, burst_seconds, settings) = {
        let guard = store.lock().unwrap_or_else(|e| e.into_inner());
        let tel = guard
            .telemetry_window(since, now, 10_000)
            .unwrap_or_default();
        let (be, bs) = guard
            .burst_stats_since(now.saturating_sub(ONE_DAY_MS))
            .unwrap_or((0, 0));
        let st = guard.load_settings().unwrap_or_default();
        (tel, guard.db_size_bytes(), be, bs, st)
    };

    let snap = rules_engine::analyze_bundle(
        bundle,
        telemetry,
        db_size,
        true,
        burst_events,
        burst_seconds,
    );

    let guard = store.lock().unwrap_or_else(|e| e.into_inner());
    guard.save_snapshot(&snap).map_err(|e| e.to_string())?;

    if settings.notifications.on_crash_or_reboot {
        if let Some(latest_crit) = snap
            .incidents
            .iter()
            .find(|i| i.severity == Severity::Critical && now - i.ts_epoch_ms <= ONE_DAY_MS)
        {
            let _ = guard.enqueue_alert(&PendingAlert {
                id: format!("alert-inc-{}", latest_crit.id),
                incident_id: Some(latest_crit.id.clone()),
                severity: Severity::Critical,
                created_at_ms: now,
                title: LocalizedText::new(
                    "CrashLens — حادثه جدید شناسایی شد",
                    "CrashLens — New Incident Detected",
                ),
                body: latest_crit.title.clone(),
            });
        }
    }

    if settings.notifications.on_ssd_degraded {
        for disk in &snap.disks {
            if disk.health_pct.is_some_and(|h| h < 75) {
                let _ = guard.enqueue_alert(&PendingAlert {
                    id: format!("alert-ssd-{}", disk.device_name),
                    incident_id: None,
                    severity: Severity::Warning,
                    created_at_ms: now,
                    title: LocalizedText::new(
                        "هشدار افت سلامت SSD / SMART",
                        "SSD / SMART Health Warning",
                    ),
                    body: LocalizedText::new(
                        format!(
                            "سلامت {} به {}% رسیده است.",
                            disk.model,
                            disk.health_pct.unwrap_or(0)
                        ),
                        format!(
                            "{} health dropped to {}%.",
                            disk.model,
                            disk.health_pct.unwrap_or(0)
                        ),
                    ),
                });
            }
        }
    }

    if settings.notifications.on_recurring_crash {
        let mut seen_rules = std::collections::HashSet::new();
        for inc in &snap.incidents {
            if inc.severity == Severity::Critical
                && inc.occurrence_30d >= 2
                && seen_rules.insert(inc.rule_id.clone())
            {
                let _ = guard.enqueue_alert(&PendingAlert {
                    id: format!("alert-rec-{}", inc.rule_id),
                    incident_id: Some(inc.id.clone()),
                    severity: Severity::Warning,
                    created_at_ms: now,
                    title: LocalizedText::new("هشدار تکرار کرش سیستم", "Recurring Crash Alert"),
                    body: LocalizedText::new(
                        format!(
                            "«{}» {} بار در ۳۰ روز اخیر تکرار شده است.",
                            inc.title.fa, inc.occurrence_30d
                        ),
                        format!(
                            "\"{}\" occurred {} times in the past 30 days.",
                            inc.title.en, inc.occurrence_30d
                        ),
                    ),
                });
            }
        }
    }

    Ok(snap)
}
