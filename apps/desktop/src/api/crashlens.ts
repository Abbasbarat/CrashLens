import type {
  AppSettings,
  CleanupScanReport,
  DiagnosticSnapshot,
  DiskHealthReport,
  DnsBenchmarkReport,
  DnsProfile,
  FixReport,
  Incident,
  InternetPulse,
  LargeFileEntry,
  LearnedSolution,
  LiveEventEntry,
  LiveTelemetryFrame,
  MtuDiscoveryReport,
  NetProbeReport,
  RamScanReport,
  ReachabilityReport,
  SystemExtrasReport,
  TracertReport,
  UpdateCheckResult
} from "../types";
import { createDemoLiveEvents, createDemoLiveFrame, createDemoSnapshot, DEFAULT_SETTINGS } from "./demoData";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: {
      invoke?: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
    };
    __TAURI__?: {
      event?: {
        listen?: <T>(name: string, cb: (ev: { payload: T }) => void) => Promise<() => void>;
      };
    };
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && typeof window.__TAURI_INTERNALS__?.invoke === "function";
}

async function invokeTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!window.__TAURI_INTERNALS__?.invoke) {
    throw new Error("Tauri runtime unavailable");
  }
  return (await window.__TAURI_INTERNALS__.invoke(cmd, args)) as T;
}

export async function fetchSnapshot(): Promise<DiagnosticSnapshot> {
  if (isTauriRuntime()) {
    return await invokeTauri<DiagnosticSnapshot>("get_snapshot");
  }
  return createDemoSnapshot();
}

export async function triggerFastScan(windowHours = 24): Promise<DiagnosticSnapshot> {
  if (isTauriRuntime()) {
    return await invokeTauri<DiagnosticSnapshot>("fast_scan", { windowHours });
  }
  return createDemoSnapshot();
}

export async function triggerScan(windowHours = 24): Promise<DiagnosticSnapshot> {
  if (isTauriRuntime()) {
    return await invokeTauri<DiagnosticSnapshot>("run_scan", { windowHours });
  }
  await new Promise((r) => setTimeout(r, 500));
  return createDemoSnapshot();
}

export async function fixIncident(incident: Incident): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("fix_incident", { incident });
  }
  await new Promise((r) => setTimeout(r, 600));
  return {
    id: `demo-fix-${Date.now()}`,
    target_key: `app:${(incident.suspect_module ?? incident.rule_id).toLowerCase()}`,
    incident_id: incident.id,
    fixed_at_ms: Date.now(),
    success: true,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: `گزارش رفع مشکل: ${incident.title.fa}`, en: `Fix Report: ${incident.title.en}` },
    problem_summary: incident.short_reason,
    actions_summary: { fa: "۲ از ۲ اقدام ایمن انجام شد.", en: "2 of 2 safe actions completed." },
    verification: {
      fa: "خطا از لیست فعال حذف شد. فقط اگر دوباره رخ دهد مجدداً نمایش داده می‌شود.",
      en: "Cleared from active errors. Will reappear only if it recurs."
    },
    steps: [
      { label: { fa: "پاک‌سازی فایل‌های CrashDump قدیمی", en: "Clear stale crash dumps" }, ok: true, detail: { fa: "انجام شد.", en: "Done." } },
      { label: { fa: "پاک‌سازی کش DNS و فایل‌های موقت", en: "Flush DNS & temp cleanup" }, ok: true, detail: { fa: "انجام شد.", en: "Done." } }
    ]
  };
}

export async function closeHungApp(pid: number, name: string): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("close_hung_app", { pid, name });
  }
  return {
    id: `demo-pid-${pid}`,
    target_key: `pid:${pid}`,
    incident_id: `pid-${pid}`,
    fixed_at_ms: Date.now(),
    success: true,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: `بستن برنامه هنگ‌کرده: ${name}`, en: `Closed Hung App: ${name}` },
    problem_summary: { fa: `${name} پاسخ نمی‌داد.`, en: `${name} stopped responding.` },
    actions_summary: { fa: "پروسه با موفقیت بسته شد.", en: "Process terminated." },
    verification: { fa: "منابع آزاد شدند.", en: "Resources freed." },
    steps: []
  };
}

export async function requestAdminRestart(): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("request_admin_restart");
    return;
  }
  throw new Error("Admin elevation works only in the Windows desktop app.");
}

export async function fetchLiveFrame(): Promise<LiveTelemetryFrame> {
  if (isTauriRuntime()) {
    return await invokeTauri<LiveTelemetryFrame>("get_live_frame");
  }
  return createDemoLiveFrame();
}

export async function fetchLiveEvents(includeInfo: boolean): Promise<LiveEventEntry[]> {
  if (isTauriRuntime()) {
    return await invokeTauri<LiveEventEntry[]>("get_live_events", { includeInfo });
  }
  return createDemoLiveEvents();
}

export async function loadSettings(): Promise<AppSettings> {
  if (isTauriRuntime()) {
    return await invokeTauri<AppSettings>("get_settings");
  }
  const saved = localStorage.getItem("crashlens_settings");
  if (saved) {
    try { return JSON.parse(saved) as AppSettings; } catch { /* ignore */ }
  }
  return DEFAULT_SETTINGS;
}

export async function saveSettings(settings: AppSettings): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("save_settings", { settings });
    return;
  }
  localStorage.setItem("crashlens_settings", JSON.stringify(settings));
}

export async function clearHistory(): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("clear_history");
  }
}

export async function fetchInternetPulse(): Promise<InternetPulse> {
  if (isTauriRuntime()) {
    return await invokeTauri<InternetPulse>("get_internet_pulse");
  }
  return {
    checked_at_ms: Date.now(),
    online: true,
    status: "ok",
    latency_ms: 42,
    label: { fa: "آنلاین • 42ms", en: "Online • 42ms" }
  };
}

export async function runNetworkProbe(): Promise<NetProbeReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<NetProbeReport>("run_network_probe");
  }
  await new Promise((r) => setTimeout(r, 450));
  return {
    checked_at_ms: Date.now(),
    overall: "ok",
    internet_open: true,
    latency_ms: 42,
    gateway_ip: "192.168.1.1",
    active_adapter: "Wi-Fi",
    vpn_adapters: [],
    headline: { fa: "اینترنت باز و سالم است (42ms)", en: "Internet is online & healthy (42ms)" },
    explain: {
      fa: "حالت پیش‌نمایش — تمام بررسی‌های نمونه سالم هستند.",
      en: "Preview mode — sample network checks passed."
    },
    findings: [
      {
        key: "tcp",
        level: "ok",
        title: { fa: "اتصال مستقیم TCP 443", en: "Direct TCP 443" },
        summary: { fa: "پورت وب رمزنگاری‌شده باز است (42ms).", en: "HTTPS port 443 reachable (42ms)." },
        detail: "1.1.1.1:443 open (42 ms)",
        fix_id: null,
        fix_requires_admin: false
      }
    ],
    can_undo: false
  };
}

export async function applyNetworkFix(fixId: string): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("apply_network_fix", { fixId });
  }
  return {
    id: `demo-netfix-${Date.now()}`,
    target_key: `net:${fixId}`,
    incident_id: `net-${fixId}`,
    fixed_at_ms: Date.now(),
    success: true,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: `گزارش اصلاح شبکه (${fixId})`, en: `Network Fix Report (${fixId})` },
    problem_summary: { fa: "اصلاح نمونه.", en: "Sample fix." },
    actions_summary: { fa: "۱ از ۱ گام انجام شد.", en: "1 of 1 done." },
    verification: { fa: "موفق.", en: "Done." },
    steps: []
  };
}

export async function applyNetworkFixBatch(fixIds: string[]): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("apply_network_fix_batch", { fixIds });
  }
  return await applyNetworkFix(fixIds[0] ?? "flush-dns");
}

export async function unresolveIssue(targetKey?: string): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("unresolve_issue", { targetKey: targetKey ?? null });
  }
}

export async function recordGuidedResolution(args: {
  targetKey: string;
  incidentId: string;
  titleFa: string;
  titleEn: string;
  problemFa: string;
  problemEn: string;
  stepsDone: string[];
  note: string;
  resolved: boolean;
  usedLearned: boolean;
}): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("record_guided_resolution", { ...args });
  }
  return {
    id: `demo-guided-${Date.now()}`,
    target_key: args.targetKey,
    incident_id: args.incidentId,
    fixed_at_ms: Date.now(),
    success: args.resolved,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: `گزارش حل مرحله‌به‌مرحله: ${args.titleFa}`, en: `Guided Fix Report: ${args.titleEn}` },
    problem_summary: { fa: args.problemFa, en: args.problemEn },
    actions_summary: { fa: `${args.stepsDone.length} مرحله انجام شد.`, en: `${args.stepsDone.length} step(s) done.` },
    verification: { fa: args.resolved ? "حل شد و آرشیو گردید." : "هنوز حل نشده.", en: args.resolved ? "Resolved." : "Unresolved." },
    steps: args.stepsDone.map((s) => ({
      label: { fa: s, en: s },
      ok: args.resolved,
      detail: { fa: "تأیید‌شده توسط کاربر", en: "Confirmed by user" }
    }))
  };
}

export async function saveLearnedSolution(
  solution: LearnedSolution,
  incidentId: string,
  markAsResolved: boolean
): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("save_learned_solution", {
      solution,
      incidentId,
      markAsResolved
    });
  }
  return {
    id: `demo-learned-${Date.now()}`,
    target_key: solution.target_key,
    incident_id: incidentId,
    fixed_at_ms: Date.now(),
    success: markAsResolved,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: `راه‌حل یادگرفته شد: ${solution.problem_title}`, en: `Learned: ${solution.problem_title}` },
    problem_summary: { fa: solution.user_context, en: solution.user_context },
    actions_summary: { fa: `${solution.steps.length} مرحله ذخیره شد.`, en: `${solution.steps.length} step(s) saved.` },
    verification: { fa: "در حافظه ذخیره شد.", en: "Saved locally." },
    steps: []
  };
}

export async function listLearnedSolutions(): Promise<LearnedSolution[]> {
  if (isTauriRuntime()) {
    return await invokeTauri<LearnedSolution[]>("list_learned_solutions");
  }
  return [];
}

export async function deleteLearnedSolution(targetKey: string): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("delete_learned_solution", { targetKey });
  }
}

export async function runToolboxAction(actionId: string): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("run_toolbox_action", { actionId });
  }
  return {
    id: `demo-tb-${Date.now()}`,
    target_key: `toolbox:${actionId}`,
    incident_id: `toolbox-${actionId}`,
    fixed_at_ms: Date.now(),
    success: true,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: `اجرای ابزار (${actionId})`, en: `Toolbox (${actionId})` },
    problem_summary: { fa: "پیش‌نمایش", en: "Preview" },
    actions_summary: { fa: "۱ از ۱ انجام شد.", en: "1 of 1 done." },
    verification: { fa: "موفق.", en: "Done." },
    steps: []
  };
}

export async function fetchSystemExtras(): Promise<SystemExtrasReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<SystemExtrasReport>("get_system_extras");
  }
  return {
    checked_at_ms: Date.now(),
    is_admin: false,
    boot_mode: "UEFI",
    bitlocker_status: "locked",
    bitlocker_note: { fa: "نیاز به دسترسی ادمین", en: "Admin needed" },
    pagefile_allocated_mb: 4096,
    pagefile_peak_mb: 512,
    vc_x64_installed: true,
    vc_x64_version: "14.42",
    vc_x86_installed: true,
    vc_x86_version: "14.42",
    problem_devices: []
  };
}

export async function findLargeFiles(minMb = 300): Promise<LargeFileEntry[]> {
  if (isTauriRuntime()) {
    return await invokeTauri<LargeFileEntry[]>("find_large_files", { minMb });
  }
  return [];
}

export async function revealInExplorer(path: string): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("reveal_in_explorer", { path });
  }
}

export async function runQuickTracert(target: string): Promise<TracertReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<TracertReport>("run_quick_tracert", { target });
  }
  return {
    target,
    ok: true,
    hops: ["1  2 ms  192.168.1.1", "2  15 ms  10.0.0.1"],
    summary: { fa: "پیش‌نمایش", en: "Preview" }
  };
}

const DEMO_DNS_CATALOG: DnsProfile[] = [
  { id: "mokhaberat", name: { fa: "مخابرات / زیرساخت (DCI / TCI)", en: "Mokhaberat / Infrastructure (DCI)" }, group: "iran_isp", primary: "217.218.127.127", secondary: "217.218.155.155", doh_template: null, note: { fa: "سرور رسمی مخابرات و زیرساخت", en: "Official Iran DCI DNS" } },
  { id: "shatel", name: { fa: "شاتل (Shatel)", en: "Shatel ISP" }, group: "iran_isp", primary: "85.15.1.14", secondary: "85.15.1.15", doh_template: null, note: { fa: "کش اختصاصی شاتل", en: "Shatel cache DNS" } },
  { id: "respina", name: { fa: "رسپینا (Respina)", en: "Respina ISP" }, group: "iran_isp", primary: "81.12.105.62", secondary: "217.218.127.127", doh_template: null, note: { fa: "شبکه رسپینا + پشتیبان DCI", en: "Respina + DCI fallback" } },
  { id: "shecan", name: { fa: "شکن (Shecan)", en: "Shecan" }, group: "iran_anti_sanction", primary: "178.22.122.100", secondary: "185.51.200.2", doh_template: "https://free.shecan.ir/dns-query", note: { fa: "ضد تحریم وب و هوش مصنوعی", en: "Anti-sanction DNS" } },
  { id: "cloudflare", name: { fa: "کلودفلر (Cloudflare)", en: "Cloudflare" }, group: "global", primary: "1.1.1.1", secondary: "1.0.0.1", doh_template: "https://cloudflare-dns.com/dns-query", note: { fa: "سریع‌ترین DNS جهانی + DoH", en: "Fast global DNS + DoH" } },
  { id: "google", name: { fa: "گوگل (Google)", en: "Google" }, group: "global", primary: "8.8.8.8", secondary: "8.8.4.4", doh_template: "https://dns.google/dns-query", note: { fa: "پایدارترین DNS عمومی + DoH", en: "Reliable global DNS + DoH" } }
];

export async function fetchDnsCatalog(): Promise<DnsProfile[]> {
  if (isTauriRuntime()) {
    return await invokeTauri<DnsProfile[]>("get_dns_catalog");
  }
  return DEMO_DNS_CATALOG;
}

export async function runDnsBenchmark(): Promise<DnsBenchmarkReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<DnsBenchmarkReport>("run_dns_benchmark");
  }
  return {
    checked_at_ms: Date.now(),
    fastest_id: "mokhaberat",
    fastest_global_id: "cloudflare",
    fastest_domestic_id: "mokhaberat",
    items: DEMO_DNS_CATALOG.map((p, i) => ({
      profile: p,
      reachable: true,
      latency_ms: 18 + i * 11,
      global_ok: p.group !== "iran_isp",
      domestic_ok: true,
      poisoned: false,
      status: p.group === "iran_isp" ? "domestic_only" : "ok",
      status_note: { fa: `پیش‌نمایش • ${18 + i * 11}ms`, en: `Preview • ${18 + i * 11}ms` }
    }))
  };
}

export async function runMtuDiscovery(): Promise<MtuDiscoveryReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<MtuDiscoveryReport>("run_mtu_discovery");
  }
  return {
    checked_at_ms: Date.now(),
    target: "1.1.1.1",
    current_mtu: 1500,
    recommended_mtu: 1400,
    max_payload: 1372,
    ok: true,
    summary: { fa: "پیش‌نمایش — MTU بهینه: 1400", en: "Preview — optimal MTU: 1400" }
  };
}

export async function scanDiskCleanup(): Promise<CleanupScanReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<CleanupScanReport>("scan_disk_cleanup");
  }
  return {
    scanned_at_ms: Date.now(),
    total_mb: 1420,
    categories: [
      { id: "user-temp", title: { fa: "فایل‌های موقت کاربر (TEMP)", en: "User TEMP" }, description: { fa: "فایل‌های موقت", en: "Temp files" }, size_mb: 640, file_count: 120, needs_admin: false, default_selected: true },
      { id: "browser-cache", title: { fa: "کش مرورگرها (فقط Cache)", en: "Browser Cache" }, description: { fa: "فقط کش", en: "Cache only" }, size_mb: 780, file_count: 950, needs_admin: false, default_selected: false }
    ],
    large_files: []
  };
}

export async function runDiskCleanup(categoryIds: string[]): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("run_disk_cleanup", { categoryIds });
  }
  return await runToolboxAction("safe-maintenance");
}

export async function scanRamRelief(): Promise<RamScanReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<RamScanReport>("scan_ram_relief");
  }
  return {
    scanned_at_ms: Date.now(),
    used_pct: 74,
    used_gb: 11.8,
    total_gb: 16,
    candidates: [
      { pid: 1001, name: "chrome", ram_mb: 1850, is_protected: false, category: { fa: "مرورگر وب", en: "Web Browser" } },
      { pid: 2002, name: "Discord", ram_mb: 480, is_protected: false, category: { fa: "پیام‌رسان", en: "Chat" } }
    ]
  };
}

export async function closeSelectedApps(pids: number[]): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("close_selected_apps", { pids });
  }
  return {
    id: `demo-ram-${Date.now()}`,
    target_key: "ram:relief",
    incident_id: "ram-relief",
    fixed_at_ms: Date.now(),
    success: true,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: "گزارش آزادسازی رم (پیش‌نمایش)", en: "RAM Relief Report (Demo)" },
    problem_summary: { fa: "آزادسازی رم", en: "RAM Relief" },
    actions_summary: { fa: `${pids.length} برنامه بسته شد.`, en: `Closed ${pids.length} app(s).` },
    verification: { fa: "موفق.", en: "Done." },
    steps: []
  };
}

export async function recycleUserFile(path: string): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("recycle_user_file", { path });
  }
}

export async function openTaskManager(): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("open_task_manager");
  }
}

export function startServiceAlertsStream(
  onAlerts: (alerts: Array<{ title: { fa: string; en: string } }>) => void
): () => void {
  let stopped = false;
  let unlisten: (() => void) | undefined;
  if (window.__TAURI__?.event?.listen) {
    window.__TAURI__.event
      .listen<Array<{ title: { fa: string; en: string } }>>("service-alerts", (ev) => {
        if (!stopped && Array.isArray(ev.payload) && ev.payload.length > 0) {
          onAlerts(ev.payload);
        }
      })
      .then((fn) => {
        if (stopped) fn();
        else unlisten = fn;
      })
      .catch(() => {});
  }
  return () => {
    stopped = true;
    if (unlisten) unlisten();
  };
}

export async function undoNetworkFix(): Promise<FixReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<FixReport>("undo_network_fix");
  }
  return {
    id: `demo-undo-${Date.now()}`,
    target_key: "net:undo",
    incident_id: "net-undo",
    fixed_at_ms: Date.now(),
    success: false,
    needs_admin: false,
    reboot_recommended: false,
    title: { fa: "بازگردانی", en: "Undo" },
    problem_summary: { fa: "بکاپی وجود ندارد.", en: "No backup." },
    actions_summary: { fa: "۰ اقدام", en: "0 actions" },
    verification: { fa: "—", en: "—" },
    steps: []
  };
}

export async function toggleMiniMonitor(): Promise<boolean> {
  if (isTauriRuntime()) {
    return await invokeTauri<boolean>("toggle_mini_monitor");
  }
  return false;
}

export async function showMainWindow(): Promise<void> {
  if (isTauriRuntime()) {
    await invokeTauri("show_main_window");
  }
}

export async function fetchDiskHealth(): Promise<DiskHealthReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<DiskHealthReport>("get_disk_health");
  }
  await new Promise((r) => setTimeout(r, 200));
  return {
    checked_at_ms: Date.now(),
    is_admin: false,
    used_cache: false,
    drives: [
      {
        device_id: 0,
        model: "NVMe INTEL SSDPEKNU512GZ (Demo)",
        media_type: "SSD",
        bus_type: "NVMe",
        size_gb: 476.9,
        firmware: "002C",
        serial: "0000_0000_0100_0000_E4D2_5CAF_629C_5401",
        verdict: "good",
        health_pct: 96,
        temp_c: 41,
        available_spare_pct: 100,
        spare_threshold_pct: 10,
        power_on_hours: 3420,
        power_cycles: 518,
        unsafe_shutdowns: 14,
        total_reads_gb: 18420,
        total_writes_gb: 12190,
        media_errors: 0,
        error_log_entries: 0,
        warning_temp_min: 0,
        critical_temp_min: 0,
        critical_warning: 0,
        source_note: "Preview Mode (NVMe Log Page 0x02)",
        needs_admin_for_smart: false,
        attributes: [
          { id_hex: "01", name: { fa: "هشدار بحرانی", en: "Critical Warning" }, value_display: "0x00", raw_value: 0, status: "info" },
          { id_hex: "02", name: { fa: "دمای دیسک", en: "Composite Temperature" }, value_display: "41 °C", raw_value: 41, status: "info" },
          { id_hex: "05", name: { fa: "درصد مصرف عمر", en: "Percentage Used" }, value_display: "4% (سلامت 96%)", raw_value: 4, status: "info" },
          { id_hex: "0E", name: { fa: "خاموشی ناگهانی", en: "Unsafe Shutdowns" }, value_display: "14 بار", raw_value: 14, status: "info" },
          { id_hex: "0F", name: { fa: "خطاهای رسانه", en: "Media Errors" }, value_display: "0", raw_value: 0, status: "info" }
        ]
      }
    ],
    partitions: [
      { letter: "C:", label: "Windows", file_system: "NTFS", total_gb: 377.4, free_gb: 70.2, used_pct: 81.4, status: "info" },
      { letter: "D:", label: "New Volume", file_system: "NTFS", total_gb: 98.4, free_gb: 23.2, used_pct: 76.4, status: "info" }
    ]
  };
}

export async function readFullSmart(): Promise<DiskHealthReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<DiskHealthReport>("read_full_smart");
  }
  return await fetchDiskHealth();
}

export async function runReachabilityCheck(): Promise<ReachabilityReport> {
  if (isTauriRuntime()) {
    return await invokeTauri<ReachabilityReport>("run_reachability_check");
  }
  await new Promise((r) => setTimeout(r, 350));
  return {
    checked_at_ms: Date.now(),
    identity: {
      success: true,
      ip: "198.51.100.42",
      country: "Iran",
      country_code: "IR",
      city: "Tehran",
      isp: "Demo ISP",
      source: "preview"
    },
    iran_online: 8,
    iran_total: 8,
    global_online: 6,
    global_total: 8,
    sites: [
      { host: "digikala.com", label: "دیجی‌کالا / Digikala", group: "iran", online: true, status: "ok", ping_ms: 24, resolved_ip: "185.143.234.1", method: "TCP 443", reason: { fa: "قابل دسترس (24ms)", en: "Reachable (24ms)" } },
      { host: "aparat.com", label: "آپارات / Aparat", group: "iran", online: true, status: "ok", ping_ms: 19, resolved_ip: "185.143.233.1", method: "TCP 443", reason: { fa: "قابل دسترس (19ms)", en: "Reachable (19ms)" } },
      { host: "divar.ir", label: "دیوار / Divar", group: "iran", online: true, status: "ok", ping_ms: 22, resolved_ip: "185.143.232.1", method: "TCP 443", reason: { fa: "قابل دسترس (22ms)", en: "Reachable (22ms)" } },
      { host: "bpm.shaparak.ir", label: "شاپرک / Shaparak", group: "iran", online: true, status: "ok", ping_ms: 31, resolved_ip: "194.225.0.1", method: "TCP 443", reason: { fa: "قابل دسترس (31ms)", en: "Reachable (31ms)" } },
      { host: "google.com", label: "Google", group: "global", online: true, status: "ok", ping_ms: 112, resolved_ip: "142.250.185.78", method: "TCP 443", reason: { fa: "قابل دسترس (112ms)", en: "Reachable (112ms)" } },
      { host: "cloudflare.com", label: "Cloudflare", group: "global", online: true, status: "ok", ping_ms: 95, resolved_ip: "104.16.132.229", method: "TCP 443", reason: { fa: "قابل دسترس (95ms)", en: "Reachable (95ms)" } },
      { host: "youtube.com", label: "YouTube", group: "global", online: false, status: "blocked", ping_ms: null, resolved_ip: "10.10.34.35", method: "DNS", reason: { fa: "فیلتر / مسدود (DNS Sinkhole)", en: "Blocked (DNS sinkhole)" } },
      { host: "telegram.me", label: "Telegram", group: "global", online: false, status: "offline", ping_ms: null, resolved_ip: "149.154.167.99", method: "TCP 443 / ICMP", reason: { fa: "پاسخی دریافت نشد (تایم‌اوت)", en: "Timeout / Unreachable" } }
    ]
  };
}

export function startInternetPulseStream(onPulse: (pulse: InternetPulse) => void): () => void {
  let stopped = false;
  let unlisten: (() => void) | undefined;

  fetchInternetPulse()
    .then((p) => {
      if (!stopped) onPulse(p);
    })
    .catch(() => {});

  if (window.__TAURI__?.event?.listen) {
    window.__TAURI__.event
      .listen<InternetPulse>("internet-pulse", (ev) => {
        if (!stopped) onPulse(ev.payload);
      })
      .then((fn) => {
        if (stopped) fn();
        else unlisten = fn;
      })
      .catch(() => {});
  }

  return () => {
    stopped = true;
    if (unlisten) unlisten();
  };
}

/**
 * Listens for live backend push events inside Tauri v2, gracefully falling back to
 * fast polling via `get_live_frame` if `withGlobalTauri` event API isn't attached.
 */
export function startLiveTelemetryStream(onFrame: (frame: LiveTelemetryFrame) => void): () => void {
  let stopped = false;
  let timer: number | undefined;
  let unlisten: (() => void) | undefined;

  const startPolling = () => {
    const tick = async () => {
      if (stopped) return;
      try {
        const f = await fetchLiveFrame();
        if (!stopped) onFrame(f);
      } catch { /* ignore transient read */ }
      if (!stopped) timer = window.setTimeout(tick, 1000);
    };
    tick();
  };

  if (window.__TAURI__?.event?.listen) {
    window.__TAURI__.event
      .listen<LiveTelemetryFrame>("live-telemetry", (ev) => {
        if (!stopped) onFrame(ev.payload);
      })
      .then((fn) => {
        if (stopped) fn();
        else unlisten = fn;
      })
      .catch(startPolling);
  } else {
    startPolling();
  }

  return () => {
    stopped = true;
    if (timer !== undefined) clearTimeout(timer);
    if (unlisten) unlisten();
  };
}

/** Subscribes to newly pushed Warning/Error/Critical/WER events from the Rust watcher. */
export function startLiveEventsStream(onEvents: (events: LiveEventEntry[]) => void): () => void {
  let stopped = false;
  let unlisten: (() => void) | undefined;

  if (window.__TAURI__?.event?.listen) {
    window.__TAURI__.event
      .listen<LiveEventEntry[]>("live-events", (ev) => {
        if (!stopped && Array.isArray(ev.payload) && ev.payload.length > 0) {
          onEvents(ev.payload);
        }
      })
      .then((fn) => {
        if (stopped) fn();
        else unlisten = fn;
      })
      .catch(() => {});
  }

  return () => {
    stopped = true;
    if (unlisten) unlisten();
  };
}

/** Manually checks GitHub Releases for a newer stable CrashLens version (click-only). */
export async function checkForUpdate(): Promise<UpdateCheckResult> {
  if (isTauriRuntime()) {
    return await invokeTauri<UpdateCheckResult>("check_for_update");
  }
  return {
    current_version: "1.7.0",
    latest_version: null,
    update_available: false,
    status: "no_releases",
    release_name: null,
    published_at: null,
    notes: "",
    release_url: "https://github.com/Abbasbarat/CrashLens/releases",
    setup_asset_name: null,
    setup_asset_size_bytes: null,
    checked_at_ms: Date.now(),
    message: {
      fa: "در حالت پیش‌نمایش مرورگر بررسی آنلاین آپدیت غیرفعال است.",
      en: "Update check is unavailable in browser preview mode."
    }
  };
}

/** Opens a validated GitHub Release URL in the user's default browser. */
export async function openUpdateUrl(url: string): Promise<void> {
  const ok =
    url === "https://github.com/Abbasbarat/CrashLens/releases" ||
    url.startsWith("https://github.com/Abbasbarat/CrashLens/releases/tag/");
  if (!ok) {
    throw new Error("Blocked untrusted release URL.");
  }
  if (isTauriRuntime()) {
    await invokeTauri("open_update_url", { url });
  }
}
