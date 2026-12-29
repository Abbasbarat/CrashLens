use core_domain::{AppSettings, DiagnosticSnapshot, PendingAlert};
use serde::{Deserialize, Serialize};

/// Windows Named Pipe endpoint shared between `crashlens-svc` and the Tauri Tray/UI.
pub const PIPE_NAME: &str = r"\\.\pipe\crashlens-diag-v1";

/// Strictly read-only IPC requests accepted by `crashlens-svc`.
/// By design there are NO commands that mutate Windows settings, registry, or drivers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetLatestSnapshot,
    TriggerScan,
    PopPendingAlerts,
    GetSettings,
    SaveSettings { settings: AppSettings },
    ClearHistory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        version: String,
        uptime_sec: u64,
        sampling_interval_ms: u32,
        read_only: bool,
    },
    Snapshot {
        snapshot: Option<Box<DiagnosticSnapshot>>,
    },
    Alerts {
        alerts: Vec<PendingAlert>,
    },
    Settings {
        settings: AppSettings,
    },
    Ok,
    Error {
        message: String,
    },
}
