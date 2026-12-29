use crate::run_full_scan;
use chrono::Utc;
use ipc::{IpcRequest, IpcResponse};
use platform_windows::WindowsPlatform;
use std::sync::{Arc, Mutex};
use storage::CrashLensStore;

/// Dispatches strictly read-only IPC commands between `crashlens-svc` and the Tauri Tray/UI.
pub fn handle_request(
    req: IpcRequest,
    platform: &WindowsPlatform,
    store: &Arc<Mutex<CrashLensStore>>,
    started_at_ms: i64,
    sampling_interval_ms: u32,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => {
            let now = Utc::now().timestamp_millis();
            IpcResponse::Pong {
                version: env!("CARGO_PKG_VERSION").to_string(),
                uptime_sec: (now.saturating_sub(started_at_ms) / 1000) as u64,
                sampling_interval_ms,
                read_only: true,
            }
        }
        IpcRequest::GetLatestSnapshot => match store.lock().map(|g| g.latest_snapshot()) {
            Ok(Ok(snap)) => IpcResponse::Snapshot {
                snapshot: snap.map(Box::new),
            },
            Ok(Err(e)) => IpcResponse::Error {
                message: e.to_string(),
            },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcRequest::TriggerScan => match run_full_scan(platform, store) {
            Ok(snap) => IpcResponse::Snapshot {
                snapshot: Some(Box::new(snap)),
            },
            Err(e) => IpcResponse::Error { message: e },
        },
        IpcRequest::PopPendingAlerts => match store.lock().map(|g| g.pop_undelivered_alerts(10)) {
            Ok(Ok(alerts)) => IpcResponse::Alerts { alerts },
            Ok(Err(e)) => IpcResponse::Error {
                message: e.to_string(),
            },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcRequest::GetSettings => match store.lock().map(|g| g.load_settings()) {
            Ok(Ok(settings)) => IpcResponse::Settings { settings },
            Ok(Err(e)) => IpcResponse::Error {
                message: e.to_string(),
            },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcRequest::SaveSettings { settings } => {
            let now = Utc::now().timestamp_millis();
            match store.lock().map(|g| g.save_settings(&settings, now)) {
                Ok(Ok(())) => IpcResponse::Ok,
                Ok(Err(e)) => IpcResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::ClearHistory => match store.lock().map(|g| g.clear_history()) {
            Ok(Ok(())) => IpcResponse::Ok,
            Ok(Err(e)) => IpcResponse::Error {
                message: e.to_string(),
            },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
    }
}
