use serde::{Deserialize, Serialize};

/// Supported UI / report languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Fa,
    En,
}

/// Text provided in both Persian (RTL) and English (LTR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LocalizedText {
    pub fa: String,
    pub en: String,
}

impl LocalizedText {
    pub fn new(fa: impl Into<String>, en: impl Into<String>) -> Self {
        Self {
            fa: fa.into(),
            en: en.into(),
        }
    }

    pub fn pick(&self, lang: Language) -> &str {
        match lang {
            Language::Fa => &self.fa,
            Language::En => &self.en,
        }
    }
}

/// Root-cause category used across simple & IT/Debug views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Hardware,
    Driver,
    Software,
    Update,
    Network,
    Unknown,
}

impl Category {
    pub fn label(&self) -> LocalizedText {
        match self {
            Category::Hardware => LocalizedText::new("سخت‌افزار", "Hardware"),
            Category::Driver => LocalizedText::new("درایور", "Driver"),
            Category::Software => LocalizedText::new("نرم‌افزار", "Software"),
            Category::Update => LocalizedText::new("آپدیت", "Update"),
            Category::Network => LocalizedText::new("شبکه", "Network"),
            Category::Unknown => LocalizedText::new("نامشخص", "Unknown"),
        }
    }
}

/// Severity level for incidents and health checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label(&self) -> LocalizedText {
        match self {
            Severity::Critical => LocalizedText::new("بحرانی", "Critical"),
            Severity::Warning => LocalizedText::new("هشدار", "Warning"),
            Severity::Info => LocalizedText::new("اطلاع", "Info"),
        }
    }
}

/// Weighted likelihood split between root-cause categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategorySplit {
    pub category: Category,
    pub pct: u8,
}

/// Single Flight Recorder snapshot captured by the background service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub ts_epoch_ms: i64,
    pub cpu_pct: f32,
    pub ram_pct: f32,
    pub disk_queue_pct: f32,
    pub gpu_load_pct: Option<f32>,
    pub gpu_temp_c: Option<f32>,
    pub nvme_temp_c: Option<f32>,
    pub acpi_temp_c: Option<f32>,
    pub sample_interval_ms: u32,
    pub is_burst: bool,
}

impl TelemetrySample {
    /// Returns true if thermal or resource load justifies switching from 5s to 1s sampling.
    pub fn should_burst(&self, gpu_temp_threshold_c: f32) -> bool {
        let hot_gpu = self.gpu_temp_c.is_some_and(|t| t >= gpu_temp_threshold_c);
        let hot_nvme = self.nvme_temp_c.is_some_and(|t| t >= 65.0);
        let hot_acpi = self.acpi_temp_c.is_some_and(|t| t >= 85.0);
        let heavy_disk = self.disk_queue_pct >= 90.0;
        let heavy_ram = self.ram_pct >= 92.0;
        let heavy_cpu = self.cpu_pct >= 92.0;
        let heavy_gpu = self.gpu_load_pct.is_some_and(|l| l >= 95.0);
        hot_gpu || hot_nvme || hot_acpi || heavy_disk || heavy_ram || heavy_cpu || heavy_gpu
    }
}

/// Normalized OS event log record (Event Viewer / Reliability / journald / etc.).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawEvent {
    pub id: String,
    pub source: String,
    pub provider: String,
    pub event_id: u32,
    pub level: Severity,
    pub ts_epoch_ms: i64,
    pub message: String,
    pub extra: serde_json::Value,
}

/// Parsed crash dump metadata from native parser (no WinDbg required).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DumpSummary {
    pub path: String,
    pub file_name: String,
    pub ts_epoch_ms: i64,
    pub size_bytes: u64,
    pub format: String,
    pub bugcheck_code: Option<u32>,
    pub bugcheck_hex: Option<String>,
    pub bugcheck_name: Option<String>,
    pub params: [Option<String>; 4],
    pub suspect_module: Option<String>,
    pub loaded_modules: Vec<String>,
    pub parse_note: LocalizedText,
    pub deep_symbols_available: bool,
}

/// SMART / storage health entry read through official OS IOCTLs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskSmartInfo {
    pub device_name: String,
    pub model: String,
    pub bus_type: String,
    pub health_pct: Option<u8>,
    pub temp_c: Option<f32>,
    pub media_errors: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub free_space_pct: Option<f32>,
    pub status: Severity,
}

/// Official hardware sensor reading. Unavailable sensors are explicitly reported honestly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorReading {
    pub id: String,
    pub label: LocalizedText,
    pub value: Option<f32>,
    pub unit: String,
    pub source_api: String,
    pub available: bool,
    pub status: Severity,
    pub note: LocalizedText,
}

fn default_driver_state() -> String {
    "unknown".to_string()
}

/// Installed driver inventory entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriverInfo {
    pub display_name: String,
    pub module_name: String,
    pub version: String,
    pub provider: String,
    pub driver_date: Option<String>,
    pub installed_at_ms: Option<i64>,
    pub is_signed: bool,
    pub status_code: u32,
    pub has_error: bool,
    pub recently_updated: bool,
    pub linked_incident_ids: Vec<String>,
    #[serde(default = "default_driver_state")]
    pub state: String, // "running" | "stopped" | "missing" | "unknown"
    #[serde(default)]
    pub is_missing_driver: bool, // true for PnP ConfigManagerErrorCode == 28
    #[serde(default)]
    pub signature_known: bool, // true ONLY when Win32_PnPSignedDriver matched and reported IsSigned
}

/// OS / cumulative / driver update marker for timeline correlation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateEvent {
    pub kb_id: String,
    pub title: String,
    pub installed_at_ms: i64,
    pub source: String,
    pub success: bool,
}

/// Last boot timing phase breakdown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootPhase {
    pub name: LocalizedText,
    pub duration_sec: f32,
}

/// Startup item impact entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartupApp {
    pub name: String,
    pub command: String,
    pub location: String,
    pub impact: String,
    pub est_delay_sec: f32,
}

/// Network / DNS / NIC stability event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub adapter: String,
    pub event_id: u32,
    pub provider: String,
    pub ts_epoch_ms: i64,
    pub severity: Severity,
    pub summary: LocalizedText,
    pub raw_message: String,
}

/// System hardware/OS summary metadata (sanitizable on export).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemSummary {
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub hostname: String,
    pub username: String,
    pub cpu_model: String,
    pub total_ram_gb: f32,
    pub gpu_model: String,
    pub local_ip: Option<String>,
    pub last_boot_ms: i64,
    pub uptime_sec: u64,
}

/// Fully correlated diagnostic incident shown in Simple & IT/Debug views.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub ts_epoch_ms: i64,
    pub severity: Severity,
    pub category: Category,
    pub confidence: u8,
    pub split: Vec<CategorySplit>,
    pub occurrence_30d: u32,
    pub rule_id: String,
    pub title: LocalizedText,
    pub short_reason: LocalizedText,
    pub story: LocalizedText,
    pub change_context: LocalizedText,
    pub evidence: Vec<LocalizedText>,
    pub fix_steps: Vec<LocalizedText>,
    pub bugcheck_hex: Option<String>,
    pub bugcheck_name: Option<String>,
    pub suspect_module: Option<String>,
    pub raw_events: Vec<RawEvent>,
    pub dump: Option<DumpSummary>,
    pub flight_samples: Vec<TelemetrySample>,
}

/// Weighted 0–100 health score breakdown across all 5 stability dimensions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthScore {
    pub overall: u8,
    pub stability: u8,
    pub hardware: u8,
    pub drivers: u8,
    pub performance: u8,
    pub network: u8,
    pub status: LocalizedText,
    pub computed_at_ms: i64,
}

/// Live event feed row (Critical / Error / Warning / optional Info from System, App, WER, Operational).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveEventEntry {
    pub id: String,
    pub log_name: String,
    pub provider: String,
    pub event_id: u32,
    pub level: Severity,
    pub ts_epoch_ms: i64,
    pub title: String,
    pub message: String,
}

/// Live running process snapshot (highlights high RAM or hung/Not Responding windows).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub ram_mb: f32,
    pub is_hung: bool,
}

/// Real-time 1-second frame pushed continuously from backend to the desktop UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveTelemetryFrame {
    pub sample: TelemetrySample,
    pub disk_active_pct: f32,
    pub ram_used_gb: f32,
    pub ram_total_gb: f32,
    pub net_rx_kbps: f32,
    pub net_tx_kbps: f32,
    pub uptime_sec: u64,
    pub top_processes: Vec<ProcessEntry>,
}

/// Result of one automated safe repair step inside a fix run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixStepOutcome {
    pub label: LocalizedText,
    pub ok: bool,
    pub detail: LocalizedText,
}

/// Simple bilingual report returned after the user clicks "Fix Automatically".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixReport {
    pub id: String,
    pub target_key: String,
    pub incident_id: String,
    pub fixed_at_ms: i64,
    pub success: bool,
    pub needs_admin: bool,
    pub reboot_recommended: bool,
    pub title: LocalizedText,
    pub problem_summary: LocalizedText,
    pub actions_summary: LocalizedText,
    pub verification: LocalizedText,
    pub steps: Vec<FixStepOutcome>,
}

/// Marker stored in SQLite so fixed pre-fix errors disappear from the active list
/// (and reappear automatically only if the same issue happens again after `fixed_at_ms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedMarker {
    pub target_key: String,
    pub fixed_at_ms: i64,
    pub label: String,
}

/// A solution taught to CrashLens by the user and persisted locally in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedSolution {
    pub target_key: String,
    pub problem_title: String,
    pub user_context: String,
    pub solution_text: String,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default = "default_times_used")]
    pub times_used: u32,
    pub saved_at_ms: i64,
}

fn default_times_used() -> u32 {
    1
}

/// Complete diagnostic snapshot served to the Tauri desktop app.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticSnapshot {
    pub generated_at_ms: i64,
    pub system: SystemSummary,
    pub health: HealthScore,
    pub incidents: Vec<Incident>,
    pub sensors: Vec<SensorReading>,
    pub disks: Vec<DiskSmartInfo>,
    pub drivers: Vec<DriverInfo>,
    pub updates: Vec<UpdateEvent>,
    pub boot_phases: Vec<BootPhase>,
    pub startup_apps: Vec<StartupApp>,
    pub network_events: Vec<NetworkEvent>,
    #[serde(default)]
    pub recent_telemetry: Vec<TelemetrySample>,
    #[serde(default)]
    pub live_events: Vec<LiveEventEntry>,
    #[serde(default)]
    pub top_processes: Vec<ProcessEntry>,
    #[serde(default)]
    pub whea_count_30d: u32,
    #[serde(default)]
    pub kernel_power_41_30d: u32,
    #[serde(default)]
    pub wer_reports_30d: u32,
    #[serde(default)]
    pub live_kernel_events_30d: u32,
    #[serde(default)]
    pub ram_diag_status: LocalizedText,
    #[serde(default)]
    pub db_size_bytes: u64,
    #[serde(default)]
    pub service_running: bool,
    #[serde(default)]
    pub burst_events_24h: u32,
    #[serde(default)]
    pub burst_seconds_24h: u32,
    #[serde(default)]
    pub collector_warnings: Vec<String>,
    #[serde(default = "default_window_hours")]
    pub window_hours: u32,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub resolved_markers: Vec<ResolvedMarker>,
    #[serde(default)]
    pub fix_reports: Vec<FixReport>,
    #[serde(default)]
    pub learned_solutions: Vec<LearnedSolution>,
}

fn default_window_hours() -> u32 {
    24
}

/// Hybrid time + disk cap retention policy (default: 90 days / 300 MB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionConfig {
    pub max_days: u32,
    pub max_mb: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            max_days: 90,
            max_mb: 300,
        }
    }
}

/// Smart System Tray notification preferences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NotificationConfig {
    pub on_crash_or_reboot: bool,
    pub on_high_temp: bool,
    pub on_ssd_degraded: bool,
    pub on_recurring_crash: bool,
    pub gpu_temp_threshold_c: f32,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            on_crash_or_reboot: true,
            on_high_temp: true,
            on_ssd_degraded: true,
            on_recurring_crash: true,
            gpu_temp_threshold_c: 82.0,
        }
    }
}

/// Pending tray notification queued by the background service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingAlert {
    pub id: String,
    pub incident_id: Option<String>,
    pub severity: Severity,
    pub created_at_ms: i64,
    pub title: LocalizedText,
    pub body: LocalizedText,
}

/// Privacy redaction options (enabled by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionPolicy {
    pub enabled: bool,
    pub mask_username: bool,
    pub mask_hostname: bool,
    pub mask_ip: bool,
    pub mask_personal_paths: bool,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            mask_username: true,
            mask_hostname: true,
            mask_ip: true,
            mask_personal_paths: true,
        }
    }
}

/// User settings persisted locally in SQLite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppSettings {
    pub language: Language,
    pub theme: String,
    pub default_mode: String,
    pub retention: RetentionConfig,
    pub notifications: NotificationConfig,
    pub redaction: RedactionPolicy,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: Language::Fa,
            theme: "dark".to_string(),
            default_mode: "simple".to_string(),
            retention: RetentionConfig::default(),
            notifications: NotificationConfig::default(),
            redaction: RedactionPolicy::default(),
        }
    }
}

/// Raw collection bundle produced by any OS implementation before correlation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawCollectionBundle {
    pub collected_at_ms: i64,
    pub system: Option<SystemSummary>,
    pub events: Vec<RawEvent>,
    pub live_events: Vec<LiveEventEntry>,
    pub top_processes: Vec<ProcessEntry>,
    pub dumps: Vec<DumpSummary>,
    pub sensors: Vec<SensorReading>,
    pub disks: Vec<DiskSmartInfo>,
    pub drivers: Vec<DriverInfo>,
    pub updates: Vec<UpdateEvent>,
    pub boot_phases: Vec<BootPhase>,
    pub startup_apps: Vec<StartupApp>,
    pub network_events: Vec<NetworkEvent>,
    pub ram_diag_status: LocalizedText,
    pub warnings: Vec<String>,
}

/// Severity level for live internet & network diagnostic checks (inspired by Arahox).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetLevel {
    Ok,
    Info,
    Warning,
    Error,
}

/// Single diagnostic finding from the integrated Internet/Network Doctor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFinding {
    pub key: String,
    pub level: NetLevel,
    pub title: LocalizedText,
    pub summary: LocalizedText,
    pub detail: String,
    pub fix_id: Option<String>,
    pub fix_requires_admin: bool,
}

/// Complete live internet & network diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetProbeReport {
    pub checked_at_ms: i64,
    pub overall: NetLevel,
    pub internet_open: bool,
    pub latency_ms: Option<u32>,
    pub gateway_ip: Option<String>,
    pub active_adapter: Option<String>,
    pub vpn_adapters: Vec<String>,
    pub headline: LocalizedText,
    pub explain: LocalizedText,
    pub findings: Vec<NetFinding>,
    pub can_undo: bool,
}

/// Lightweight real-time internet status pulse for the top bar and Mini-Monitor HUD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternetPulse {
    pub checked_at_ms: i64,
    pub online: bool,
    pub status: NetLevel,
    pub latency_ms: Option<u32>,
    pub label: LocalizedText,
}

/// Partition / logical volume disk space usage (C:, D:, etc.).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PartitionInfo {
    pub letter: String,
    pub label: String,
    pub file_system: String,
    pub total_gb: f32,
    pub free_gb: f32,
    pub used_pct: f32,
    pub status: Severity,
}

/// Single CrystalDiskInfo-style SMART attribute or NVMe health counter row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartAttribute {
    pub id_hex: String,
    pub name: LocalizedText,
    pub value_display: String,
    pub raw_value: u64,
    pub status: Severity,
}

/// Rich per-drive CrystalDiskInfo-inspired health & telemetry profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskDetail {
    pub device_id: u32,
    pub model: String,
    pub media_type: String,
    pub bus_type: String,
    pub size_gb: f32,
    pub firmware: String,
    pub serial: String,
    /// One of `"good"`, `"caution"`, `"bad"`, or `"locked"` (needs Admin Allow).
    pub verdict: String,
    pub health_pct: Option<u8>,
    pub temp_c: Option<f32>,
    pub available_spare_pct: Option<u8>,
    pub spare_threshold_pct: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub total_reads_gb: Option<f64>,
    pub total_writes_gb: Option<f64>,
    pub media_errors: Option<u64>,
    pub error_log_entries: Option<u64>,
    pub warning_temp_min: Option<u32>,
    pub critical_temp_min: Option<u32>,
    pub critical_warning: Option<u8>,
    pub source_note: String,
    pub needs_admin_for_smart: bool,
    pub attributes: Vec<SmartAttribute>,
}

/// Full CrystalDiskInfo-style snapshot for all disks and partitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskHealthReport {
    pub checked_at_ms: i64,
    pub is_admin: bool,
    pub used_cache: bool,
    pub drives: Vec<DiskDetail>,
    pub partitions: Vec<PartitionInfo>,
}

/// Public IP & geolocation identity (inspired by FilterCheck).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkIdentity {
    pub success: bool,
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub isp: String,
    pub source: String,
}

/// Reachability & latency check for a single domestic (Iran) or international site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePingResult {
    pub host: String,
    pub label: String,
    /// `"iran"` or `"global"`.
    pub group: String,
    pub online: bool,
    /// One of `"ok"`, `"blocked"`, `"dns_error"`, `"offline"`.
    pub status: String,
    pub ping_ms: Option<u32>,
    pub resolved_ip: Option<String>,
    pub method: String,
    pub reason: LocalizedText,
}

/// Combined FilterCheck-inspired report: public IP/location + Iran & Global site pings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityReport {
    pub checked_at_ms: i64,
    pub identity: NetworkIdentity,
    pub iran_online: u32,
    pub iran_total: u32,
    pub global_online: u32,
    pub global_total: u32,
    pub sites: Vec<SitePingResult>,
}

/// Read-only system health & recovery metadata (Stabiro / Ashampoo / IObit / LetRecovery inspired).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemExtrasReport {
    pub checked_at_ms: i64,
    pub is_admin: bool,
    pub boot_mode: String,
    pub bitlocker_status: String,
    pub bitlocker_note: LocalizedText,
    pub pagefile_allocated_mb: Option<u32>,
    pub pagefile_peak_mb: Option<u32>,
    pub vc_x64_installed: bool,
    pub vc_x64_version: String,
    pub vc_x86_installed: bool,
    pub vc_x86_version: String,
    pub problem_devices: Vec<DeviceIssueEntry>,
}

/// Non-OK PnP device entry shown in the lightweight Device Tree status card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIssueEntry {
    pub name: String,
    pub class_name: String,
    pub status: String,
    pub error_code: u32,
}

/// Large user file entry found by the read-only disk space analyzer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LargeFileEntry {
    pub path: String,
    pub name: String,
    pub size_mb: f64,
    pub folder_label: String,
}

/// Quick traceroute hop output for pinpointing router vs ISP vs international drops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracertReport {
    pub target: String,
    pub ok: bool,
    pub hops: Vec<String>,
    pub summary: LocalizedText,
}

/// One safe reclaimable disk cleanup category (zero registry cleaning).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupCategory {
    pub id: String,
    pub title: LocalizedText,
    pub description: LocalizedText,
    pub size_mb: f64,
    pub file_count: u32,
    pub needs_admin: bool,
    pub default_selected: bool,
}

/// Full read-only disk cleanup scan result (categories + large user files).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupScanReport {
    pub scanned_at_ms: i64,
    pub total_mb: f64,
    pub categories: Vec<CleanupCategory>,
    pub large_files: Vec<LargeFileEntry>,
}

/// Process entry enriched with safety protection & category label for RAM relief.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RamProcessCandidate {
    pub pid: u32,
    pub name: String,
    pub ram_mb: f32,
    pub is_protected: bool,
    pub category: LocalizedText,
}

/// Real-time RAM consumer scan report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RamScanReport {
    pub scanned_at_ms: i64,
    pub used_pct: f32,
    pub used_gb: f32,
    pub total_gb: f32,
    pub candidates: Vec<RamProcessCandidate>,
}

/// Curated DNS resolver profile (Iranian ISP/infra, Iranian anti-sanction, or global public).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProfile {
    pub id: String,
    pub name: LocalizedText,
    /// One of `"iran_isp"`, `"iran_anti_sanction"`, or `"global"`.
    pub group: String,
    pub primary: String,
    pub secondary: String,
    pub doh_template: Option<String>,
    pub note: LocalizedText,
}

/// Live UDP 53 benchmark & poisoning check result for one DNS profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBenchmarkItem {
    pub profile: DnsProfile,
    pub reachable: bool,
    pub latency_ms: Option<u32>,
    pub global_ok: bool,
    pub domestic_ok: bool,
    pub poisoned: bool,
    /// One of `"ok"`, `"domestic_only"`, `"poisoned"`, or `"timeout"`.
    pub status: String,
    pub status_note: LocalizedText,
}

/// Full parallel benchmark report across Iranian ISP, anti-sanction & global DNS resolvers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBenchmarkReport {
    pub checked_at_ms: i64,
    pub fastest_id: Option<String>,
    pub fastest_global_id: Option<String>,
    pub fastest_domestic_id: Option<String>,
    pub items: Vec<DnsBenchmarkItem>,
}

/// Result of binary-search MTU discovery (`ping -f -l`) for Iranian ISP/PPPoE and VPN tunnels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtuDiscoveryReport {
    pub checked_at_ms: i64,
    pub target: String,
    pub current_mtu: Option<u32>,
    pub recommended_mtu: Option<u32>,
    pub max_payload: Option<u32>,
    pub ok: bool,
    pub summary: LocalizedText,
}
