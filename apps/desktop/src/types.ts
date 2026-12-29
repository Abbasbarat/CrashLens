export type Language = "fa" | "en";
export type Theme = "dark" | "light";
export type ViewMode = "simple" | "expert";
export type Category = "hardware" | "driver" | "software" | "update" | "network" | "unknown";
export type Severity = "info" | "warning" | "critical";

export interface LocalizedText {
  fa: string;
  en: string;
}

export interface CategorySplit {
  category: Category;
  pct: number;
}

export interface TelemetrySample {
  ts_epoch_ms: number;
  cpu_pct: number;
  ram_pct: number;
  disk_queue_pct: number;
  gpu_load_pct: number | null;
  gpu_temp_c: number | null;
  nvme_temp_c: number | null;
  acpi_temp_c: number | null;
  sample_interval_ms: number;
  is_burst: boolean;
}

export interface RawEvent {
  id: string;
  source: string;
  provider: string;
  event_id: number;
  level: Severity;
  ts_epoch_ms: number;
  message: string;
  extra: unknown;
}

export interface DumpSummary {
  path: string;
  file_name: string;
  ts_epoch_ms: number;
  size_bytes: number;
  format: string;
  bugcheck_code: number | null;
  bugcheck_hex: string | null;
  bugcheck_name: string | null;
  params: [string | null, string | null, string | null, string | null];
  suspect_module: string | null;
  loaded_modules: string[];
  parse_note: LocalizedText;
  deep_symbols_available: boolean;
}

export interface DiskSmartInfo {
  device_name: string;
  model: string;
  bus_type: string;
  health_pct: number | null;
  temp_c: number | null;
  media_errors: number | null;
  power_on_hours: number | null;
  free_space_pct: number | null;
  status: Severity;
}

export interface SensorReading {
  id: string;
  label: LocalizedText;
  value: number | null;
  unit: string;
  source_api: string;
  available: boolean;
  status: Severity;
  note: LocalizedText;
}

export interface DriverInfo {
  display_name: string;
  module_name: string;
  version: string;
  provider: string;
  driver_date: string | null;
  installed_at_ms: number | null;
  is_signed: boolean;
  signature_known: boolean;
  status_code: number;
  has_error: boolean;
  is_missing_driver: boolean;
  state: "running" | "stopped" | "missing" | "unknown";
  recently_updated: boolean;
  linked_incident_ids: string[];
}

export interface UpdateEvent {
  kb_id: string;
  title: string;
  installed_at_ms: number;
  source: string;
  success: boolean;
}

export interface BootPhase {
  name: LocalizedText;
  duration_sec: number;
}

export interface StartupApp {
  name: string;
  command: string;
  location: string;
  impact: string;
  est_delay_sec: number;
}

export interface NetworkEvent {
  adapter: string;
  event_id: number;
  provider: string;
  ts_epoch_ms: number;
  severity: Severity;
  summary: LocalizedText;
  raw_message: string;
}

export interface SystemSummary {
  os_name: string;
  os_version: string;
  os_build: string;
  hostname: string;
  username: string;
  cpu_model: string;
  total_ram_gb: number;
  gpu_model: string;
  local_ip: string | null;
  last_boot_ms: number;
  uptime_sec: number;
}

export interface Incident {
  id: string;
  ts_epoch_ms: number;
  severity: Severity;
  category: Category;
  confidence: number;
  split: CategorySplit[];
  occurrence_30d: number;
  rule_id: string;
  title: LocalizedText;
  short_reason: LocalizedText;
  story: LocalizedText;
  change_context: LocalizedText;
  evidence: LocalizedText[];
  fix_steps: LocalizedText[];
  bugcheck_hex: string | null;
  bugcheck_name: string | null;
  suspect_module: string | null;
  raw_events: RawEvent[];
  dump: DumpSummary | null;
  flight_samples: TelemetrySample[];
}

export interface HealthScore {
  overall: number;
  stability: number;
  hardware: number;
  drivers: number;
  performance: number;
  network: number;
  status: LocalizedText;
  computed_at_ms: number;
}

export interface LiveEventEntry {
  id: string;
  log_name: string;
  provider: string;
  event_id: number;
  level: Severity;
  ts_epoch_ms: number;
  title: string;
  message: string;
}

export interface ProcessEntry {
  pid: number;
  name: string;
  ram_mb: number;
  is_hung: boolean;
}

export interface LiveTelemetryFrame {
  sample: TelemetrySample;
  disk_active_pct: number;
  ram_used_gb: number;
  ram_total_gb: number;
  net_rx_kbps: number;
  net_tx_kbps: number;
  uptime_sec: number;
  top_processes: ProcessEntry[];
}

export interface FixStepOutcome {
  label: LocalizedText;
  ok: boolean;
  detail: LocalizedText;
}

export interface FixReport {
  id: string;
  target_key: string;
  incident_id: string;
  fixed_at_ms: number;
  success: boolean;
  needs_admin: boolean;
  reboot_recommended: boolean;
  title: LocalizedText;
  problem_summary: LocalizedText;
  actions_summary: LocalizedText;
  verification: LocalizedText;
  steps: FixStepOutcome[];
}

export interface ResolvedMarker {
  target_key: string;
  fixed_at_ms: number;
  label: string;
}

export interface LearnedSolution {
  target_key: string;
  problem_title: string;
  user_context: string;
  solution_text: string;
  steps: string[];
  times_used: number;
  saved_at_ms: number;
}

export interface DiagnosticSnapshot {
  generated_at_ms: number;
  system: SystemSummary;
  health: HealthScore;
  incidents: Incident[];
  sensors: SensorReading[];
  disks: DiskSmartInfo[];
  drivers: DriverInfo[];
  updates: UpdateEvent[];
  boot_phases: BootPhase[];
  startup_apps: StartupApp[];
  network_events: NetworkEvent[];
  recent_telemetry: TelemetrySample[];
  live_events: LiveEventEntry[];
  top_processes: ProcessEntry[];
  whea_count_30d: number;
  kernel_power_41_30d: number;
  wer_reports_30d: number;
  live_kernel_events_30d: number;
  ram_diag_status: LocalizedText;
  db_size_bytes: number;
  service_running: boolean;
  burst_events_24h: number;
  burst_seconds_24h: number;
  collector_warnings: string[];
  window_hours?: number;
  is_admin?: boolean;
  resolved_markers?: ResolvedMarker[];
  fix_reports?: FixReport[];
  learned_solutions?: LearnedSolution[];
}

export interface AppSettings {
  language: Language;
  theme: Theme;
  default_mode: ViewMode;
  retention: { max_days: number; max_mb: number };
  notifications: {
    on_crash_or_reboot: boolean;
    on_high_temp: boolean;
    on_ssd_degraded: boolean;
    on_recurring_crash: boolean;
    gpu_temp_threshold_c: number;
  };
  redaction: {
    enabled: boolean;
    mask_username: boolean;
    mask_hostname: boolean;
    mask_ip: boolean;
    mask_personal_paths: boolean;
  };
}

export type NetLevel = "ok" | "info" | "warning" | "error";

export interface NetFinding {
  key: string;
  level: NetLevel;
  title: LocalizedText;
  summary: LocalizedText;
  detail: string;
  fix_id: string | null;
  fix_requires_admin: boolean;
}

export interface NetProbeReport {
  checked_at_ms: number;
  overall: NetLevel;
  internet_open: boolean;
  latency_ms: number | null;
  gateway_ip: string | null;
  active_adapter: string | null;
  vpn_adapters: string[];
  headline: LocalizedText;
  explain: LocalizedText;
  findings: NetFinding[];
  can_undo: boolean;
}

export interface InternetPulse {
  checked_at_ms: number;
  online: boolean;
  status: NetLevel;
  latency_ms: number | null;
  label: LocalizedText;
}

export interface PartitionInfo {
  letter: string;
  label: string;
  file_system: string;
  total_gb: number;
  free_gb: number;
  used_pct: number;
  status: Severity;
}

export interface SmartAttribute {
  id_hex: string;
  name: LocalizedText;
  value_display: string;
  raw_value: number;
  status: Severity;
}

export interface DiskDetail {
  device_id: number;
  model: string;
  media_type: string;
  bus_type: string;
  size_gb: number;
  firmware: string;
  serial: string;
  verdict: "good" | "caution" | "bad" | "locked" | string;
  health_pct: number | null;
  temp_c: number | null;
  available_spare_pct: number | null;
  spare_threshold_pct: number | null;
  power_on_hours: number | null;
  power_cycles: number | null;
  unsafe_shutdowns: number | null;
  total_reads_gb: number | null;
  total_writes_gb: number | null;
  media_errors: number | null;
  error_log_entries: number | null;
  warning_temp_min: number | null;
  critical_temp_min: number | null;
  critical_warning: number | null;
  source_note: string;
  needs_admin_for_smart: boolean;
  attributes: SmartAttribute[];
}

export interface DiskHealthReport {
  checked_at_ms: number;
  is_admin: boolean;
  used_cache: boolean;
  drives: DiskDetail[];
  partitions: PartitionInfo[];
}

export interface NetworkIdentity {
  success: boolean;
  ip: string;
  country: string;
  country_code: string;
  city: string;
  isp: string;
  source: string;
}

export interface SitePingResult {
  host: string;
  label: string;
  group: "iran" | "global" | string;
  online: boolean;
  status: "ok" | "blocked" | "dns_error" | "offline" | string;
  ping_ms: number | null;
  resolved_ip: string | null;
  method: string;
  reason: LocalizedText;
}

export interface ReachabilityReport {
  checked_at_ms: number;
  identity: NetworkIdentity;
  iran_online: number;
  iran_total: number;
  global_online: number;
  global_total: number;
  sites: SitePingResult[];
}

export interface DeviceIssueEntry {
  name: string;
  class_name: string;
  status: string;
  error_code: number;
}

export interface SystemExtrasReport {
  checked_at_ms: number;
  is_admin: boolean;
  boot_mode: string;
  bitlocker_status: string;
  bitlocker_note: LocalizedText;
  pagefile_allocated_mb: number | null;
  pagefile_peak_mb: number | null;
  vc_x64_installed: boolean;
  vc_x64_version: string;
  vc_x86_installed: boolean;
  vc_x86_version: string;
  problem_devices: DeviceIssueEntry[];
}

export interface LargeFileEntry {
  path: string;
  name: string;
  size_mb: number;
  folder_label: string;
}

export interface TracertReport {
  target: string;
  ok: boolean;
  hops: string[];
  summary: LocalizedText;
}

export interface CleanupCategory {
  id: string;
  title: LocalizedText;
  description: LocalizedText;
  size_mb: number;
  file_count: number;
  needs_admin: boolean;
  default_selected: boolean;
}

export interface CleanupScanReport {
  scanned_at_ms: number;
  total_mb: number;
  categories: CleanupCategory[];
  large_files: LargeFileEntry[];
}

export interface RamProcessCandidate {
  pid: number;
  name: string;
  ram_mb: number;
  is_protected: boolean;
  category: LocalizedText;
}

export interface RamScanReport {
  scanned_at_ms: number;
  used_pct: number;
  used_gb: number;
  total_gb: number;
  candidates: RamProcessCandidate[];
}

export interface DnsProfile {
  id: string;
  name: LocalizedText;
  group: "iran_isp" | "iran_anti_sanction" | "global";
  primary: string;
  secondary: string;
  doh_template: string | null;
  note: LocalizedText;
}

export interface DnsBenchmarkItem {
  profile: DnsProfile;
  reachable: boolean;
  latency_ms: number | null;
  global_ok: boolean;
  domestic_ok: boolean;
  poisoned: boolean;
  status: "ok" | "domestic_only" | "poisoned" | "timeout";
  status_note: LocalizedText;
}

export interface DnsBenchmarkReport {
  checked_at_ms: number;
  fastest_id: string | null;
  fastest_global_id: string | null;
  fastest_domestic_id: string | null;
  items: DnsBenchmarkItem[];
}

export interface MtuDiscoveryReport {
  checked_at_ms: number;
  target: string;
  current_mtu: number | null;
  recommended_mtu: number | null;
  max_payload: number | null;
  ok: boolean;
  summary: LocalizedText;
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string | null;
  update_available: boolean;
  status: "up_to_date" | "update_available" | "no_releases" | "rate_limited" | "error";
  release_name: string | null;
  published_at: string | null;
  notes: string;
  release_url: string | null;
  setup_asset_name: string | null;
  setup_asset_size_bytes: number | null;
  checked_at_ms: number;
  message: LocalizedText;
}
