import type { AppSettings, DiagnosticSnapshot, LiveEventEntry, LiveTelemetryFrame } from "../types";

export const DEFAULT_SETTINGS: AppSettings = {
  language: "fa",
  theme: "dark",
  default_mode: "simple",
  retention: { max_days: 90, max_mb: 300 },
  notifications: {
    on_crash_or_reboot: true,
    on_high_temp: true,
    on_ssd_degraded: true,
    on_recurring_crash: true,
    gpu_temp_threshold_c: 82
  },
  redaction: {
    enabled: true,
    mask_username: true,
    mask_hostname: true,
    mask_ip: true,
    mask_personal_paths: true
  }
};

const NOW = Date.now();

export function createDemoSnapshot(): DiagnosticSnapshot {
  return {
    generated_at_ms: NOW,
    system: {
      os_name: "Windows 11 Pro",
      os_version: "23H2",
      os_build: "22631.4317",
      hostname: "SAMPLE-DESKTOP",
      username: "sample_user",
      cpu_model: "Sample Desktop CPU",
      total_ram_gb: 32,
      gpu_model: "NVIDIA GeForce (Demo)",
      local_ip: "192.168.1.42",
      last_boot_ms: NOW - 42 * 60 * 1000,
      uptime_sec: 2520
    },
    health: {
      overall: 76,
      stability: 64,
      hardware: 88,
      drivers: 61,
      performance: 86,
      network: 79,
      status: { fa: "نیازمند بررسی درایور", en: "Driver attention needed" },
      computed_at_ms: NOW
    },
    incidents: [
      {
        id: "dmp-demo-1",
        ts_epoch_ms: NOW - 45 * 60 * 1000,
        severity: "critical",
        category: "driver",
        confidence: 82,
        split: [
          { category: "driver", pct: 82 },
          { category: "hardware", pct: 18 }
        ],
        occurrence_30d: 2,
        rule_id: "WIN-BSOD-00000116",
        title: {
          fa: "فریز صفحه و ری‌استارت ناگهانی (درایور گرافیک)",
          en: "Screen freeze & unexpected reboot (GPU driver)"
        },
        short_reason: {
          fa: "درایور کارت گرافیک (nvlddmkm.sys) پاسخ نداد و سیستم ری‌استارت شد.",
          en: "The graphics driver (nvlddmkm.sys) stopped responding and triggered a reset."
        },
        story: {
          fa: "در ۶۰ ثانیه پایانی، بار GPU به ۹۸٪ و دما به ۸۷°C رسید. درایور گرافیک که ۱۸ ساعت قبل آپدیت شده بود پاسخ نداد و صفحه‌آبی 0x116 ثبت شد. خطای WHEA یا خرابی SSD در این بازه دیده نشد.",
          en: "In the final 60s, GPU load hit 98% and temperature peaked at 87°C. The GPU driver updated 18h earlier failed to respond, logging BugCheck 0x116 with zero WHEA or SSD errors."
        },
        change_context: { fa: "۱۸ ساعت بعد از آپدیت درایور", en: "18h after driver update" },
        evidence: [
          { fa: "فایل Minidump خوانده شد: 0x00000116 (nvlddmkm.sys)", en: "Minidump parsed: 0x00000116 (nvlddmkm.sys)" },
          { fa: "پرش دمای GPU در Flight Recorder: ۷۲°C ← ۸۷°C", en: "Flight Recorder GPU spike: 72°C → 87°C" },
          { fa: "خطاهای WHEA و SMART در این بازه: صفر", en: "WHEA & SMART errors in this window: 0" }
        ],
        fix_steps: [
          {
            fa: "درایور گرافیک را به نسخه پایدار قبلی (Roll Back) برگردانید یا Clean Install انجام دهید.",
            en: "Roll back the GPU driver or perform a Clean Install of a verified stable build."
          },
          {
            fa: "اگر اورکلاک یا Undervolt فعال است، موقتاً به حالت پیش‌فرض برگردانید.",
            en: "Temporarily revert any GPU overclock or undervolt settings."
          },
          {
            fa: "گردش هوای کیس و فن GPU را بررسی کنید تا دما زیر ۸۳ درجه بماند.",
            en: "Inspect case airflow and GPU fan dust to keep peak temps under 83°C."
          }
        ],
        bugcheck_hex: "0x00000116",
        bugcheck_name: "VIDEO_TDR_FAILURE",
        suspect_module: "nvlddmkm.sys",
        raw_events: [
          {
            id: "System-1001",
            source: "System",
            provider: "Microsoft-Windows-WER-SystemErrorReporting",
            event_id: 1001,
            level: "critical",
            ts_epoch_ms: NOW - 45 * 60 * 1000,
            message: "The computer has rebooted from a bugcheck: 0x00000116.",
            extra: null
          }
        ],
        dump: {
          path: "C:\\Users\\sample_user\\Desktop\\122526-8421-01.dmp",
          file_name: "122526-8421-01.dmp",
          ts_epoch_ms: NOW - 45 * 60 * 1000,
          size_bytes: 2841234,
          format: "PAGEDU64",
          bugcheck_code: 278,
          bugcheck_hex: "0x00000116",
          bugcheck_name: "VIDEO_TDR_FAILURE",
          params: ["0xffffc9041a882010", "0xfffff80561ab3d40", "0xffffffffc000009a", "0x0000000000000004"],
          suspect_module: "nvlddmkm.sys",
          loaded_modules: ["nvlddmkm.sys", "dxgkrnl.sys", "dxgmms2.sys"],
          parse_note: {
            fa: "هدر Minidump به‌صورت بومی در Rust خوانده شد (بدون WinDbg/Symbols).",
            en: "Minidump header parsed natively in Rust (no WinDbg/symbols)."
          },
          deep_symbols_available: false
        },
        flight_samples: [
          { ts_epoch_ms: NOW - 46 * 60 * 1000, cpu_pct: 48, ram_pct: 61, disk_queue_pct: 12, gpu_load_pct: 62, gpu_temp_c: 68, nvme_temp_c: 40, acpi_temp_c: 50, sample_interval_ms: 5000, is_burst: false },
          { ts_epoch_ms: NOW - 45.75 * 60 * 1000, cpu_pct: 52, ram_pct: 64, disk_queue_pct: 18, gpu_load_pct: 74, gpu_temp_c: 72, nvme_temp_c: 41, acpi_temp_c: 52, sample_interval_ms: 5000, is_burst: false },
          { ts_epoch_ms: NOW - 45.5 * 60 * 1000, cpu_pct: 65, ram_pct: 68, disk_queue_pct: 22, gpu_load_pct: 88, gpu_temp_c: 79, nvme_temp_c: 42, acpi_temp_c: 56, sample_interval_ms: 1000, is_burst: true },
          { ts_epoch_ms: NOW - 45.25 * 60 * 1000, cpu_pct: 78, ram_pct: 71, disk_queue_pct: 30, gpu_load_pct: 95, gpu_temp_c: 84, nvme_temp_c: 43, acpi_temp_c: 60, sample_interval_ms: 1000, is_burst: true },
          { ts_epoch_ms: NOW - 45.08 * 60 * 1000, cpu_pct: 81, ram_pct: 73, disk_queue_pct: 36, gpu_load_pct: 98, gpu_temp_c: 87, nvme_temp_c: 43, acpi_temp_c: 62, sample_interval_ms: 1000, is_burst: true }
        ]
      },
      {
        id: "ev-whea-demo",
        ts_epoch_ms: NOW - 6 * 86_400_000,
        severity: "critical",
        category: "hardware",
        confidence: 76,
        split: [
          { category: "hardware", pct: 76 },
          { category: "driver", pct: 24 }
        ],
        occurrence_30d: 1,
        rule_id: "WIN-HW-WHEA-0018",
        title: {
          fa: "خطای سخت‌افزاری پردازنده یا تغذیه (WHEA 18)",
          en: "Hardware CPU / Power Stability Error (WHEA 18)"
        },
        short_reason: {
          fa: "خاموشی ناگهانی همراه با خطای داخلی CPU بدون تغییر نرم‌افزاری مرتبط.",
          en: "Unclean shutdown paired with a CPU machine-check error and no nearby update."
        },
        story: {
          fa: "خطای WHEA-Logger 18 معمولاً نشانه ناپایداری ولتاژ CPU، پروفایل XMP/EXPO رم یا نوسان پاور است.",
          en: "WHEA-Logger Event 18 typically points to CPU voltage instability, aggressive RAM profiles, or PSU ripple."
        },
        change_context: { fa: "بدون آپدیت نزدیک", en: "No nearby update" },
        evidence: [
          { fa: "EventID 18 (Microsoft-Windows-WHEA-Logger)", en: "EventID 18 (Microsoft-Windows-WHEA-Logger)" },
          { fa: "Kernel-Power 41 بدون فایل Minidump", en: "Kernel-Power 41 with no Minidump written" }
        ],
        fix_steps: [
          { fa: "تنظیمات BIOS مثل XMP/EXPO یا Undervolt را موقتاً به پیش‌فرض برگردانید.", en: "Temporarily revert BIOS tweaks (XMP/EXPO, undervolt) to defaults." },
          { fa: "یک‌بار Windows Memory Diagnostic را اجرا کنید.", en: "Run Windows Memory Diagnostic once." }
        ],
        bugcheck_hex: null,
        bugcheck_name: null,
        suspect_module: null,
        raw_events: [],
        dump: null,
        flight_samples: []
      }
    ],
    sensors: [
      {
        id: "gpu-temp-nvml",
        label: { fa: "دمای کارت گرافیک (NVML)", en: "GPU Temperature (NVML)" },
        value: 64,
        unit: "°C",
        source_api: "nvidia-smi / NVML (official)",
        available: true,
        status: "warning",
        note: { fa: "اوج ۲۴ ساعت: ۸۷°C", en: "24h peak: 87°C" }
      },
      {
        id: "acpi-thermal",
        label: { fa: "ناحیه حرارتی ACPI", en: "ACPI Thermal Zone" },
        value: 52,
        unit: "°C",
        source_api: "MSAcpi_ThermalZoneTemperature",
        available: true,
        status: "info",
        note: { fa: "حسگر رسمی سیستم‌عامل", en: "Official OS thermal zone" }
      },
      {
        id: "cpu-core-temp",
        label: { fa: "دمای تک‌هسته CPU و مادربرد", en: "Per-Core CPU & Motherboard Temp" },
        value: null,
        unit: "°C",
        source_api: "Blocked by design (zero kernel driver)",
        available: false,
        status: "info",
        note: {
          fa: "در دسترس نیست (بدون درایور کرنل جانبی؛ ایمن در برابر آنتی‌ویروس و Anti-Cheat).",
          en: "Unavailable without a kernel driver (safe for AV & Anti-Cheat)."
        }
      }
    ],
    disks: [
      { device_name: "0", model: "Sample NVMe SSD 1TB", bus_type: "NVMe", health_pct: 97, temp_c: 41, media_errors: 0, power_on_hours: 1840, free_space_pct: 24, status: "info" }
    ],
    drivers: [
      { display_name: "NVIDIA Display Driver", module_name: "nvlddmkm.sys", version: "32.0.15.6636", provider: "NVIDIA", driver_date: "2026-12-23", installed_at_ms: null, is_signed: true, signature_known: true, status_code: 0, has_error: false, is_missing_driver: false, state: "running", recently_updated: true, linked_incident_ids: ["dmp-demo-1"] },
      { display_name: "Intel Ethernet I219-V", module_name: "e1dexpress.sys", version: "12.19.2.60", provider: "Intel", driver_date: "2026-08-14", installed_at_ms: null, is_signed: true, signature_known: true, status_code: 0, has_error: false, is_missing_driver: false, state: "running", recently_updated: false, linked_incident_ids: [] },
      { display_name: "Fax / Legacy Serial Driver", module_name: "serial_legacy.sys", version: "10.0.22621.1", provider: "Microsoft", driver_date: "2024-04-01", installed_at_ms: null, is_signed: true, signature_known: true, status_code: 0, has_error: false, is_missing_driver: false, state: "stopped", recently_updated: false, linked_incident_ids: [] },
      { display_name: "OEM Utility Filter", module_name: "legacy_rgb.sys", version: "1.0.2.0", provider: "OEM", driver_date: "2025-05-01", installed_at_ms: null, is_signed: false, signature_known: true, status_code: 0, has_error: false, is_missing_driver: false, state: "running", recently_updated: false, linked_incident_ids: [] },
      { display_name: "Virtual Audio Bridge", module_name: "vaudio_demo.sys", version: "", provider: "Microsoft / OEM", driver_date: null, installed_at_ms: null, is_signed: false, signature_known: false, status_code: 0, has_error: false, is_missing_driver: false, state: "unknown", recently_updated: false, linked_incident_ids: [] },
      { display_name: "PCI Simple Communications Controller", module_name: "", version: "", provider: "Unknown", driver_date: null, installed_at_ms: null, is_signed: false, signature_known: false, status_code: 28, has_error: true, is_missing_driver: true, state: "missing", recently_updated: false, linked_incident_ids: [] }
    ],
    updates: [
      { kb_id: "KB5046633", title: "Cumulative Update for Windows 11 23H2", installed_at_ms: NOW - 24 * 3_600_000, source: "Windows Update", success: true }
    ],
    boot_phases: [
      { name: { fa: "هسته و سرویس‌های اصلی", en: "Kernel & Main Path" }, duration_sec: 11.4 },
      { name: { fa: "برنامه‌های استارتاپ", en: "Post-Boot & Startup" }, duration_sec: 7.3 }
    ],
    startup_apps: [
      { name: "CloudSyncClient", command: "CloudSync.exe --tray", location: "HKCU\\Run", impact: "high", est_delay_sec: 2.4 },
      { name: "CrashLens Tray", command: "crashlens.exe --minimized", location: "HKLM\\Run", impact: "low", est_delay_sec: 0.1 }
    ],
    network_events: [
      { adapter: "Intel I219-V", event_id: 27, provider: "e1dexpress", ts_epoch_ms: NOW - 2 * 86_400_000, severity: "warning", summary: { fa: "قطع کوتاه لینک کارت شبکه", en: "Brief NIC link disconnect" }, raw_message: "Link disconnected for 4.1s." }
    ],
    recent_telemetry: [],
    live_events: createDemoLiveEvents(),
    top_processes: createDemoLiveFrame().top_processes,
    whea_count_30d: 1,
    kernel_power_41_30d: 2,
    wer_reports_30d: 3,
    live_kernel_events_30d: 1,
    ram_diag_status: { fa: "آخرین تست حافظه ثبت نشده است.", en: "No Windows Memory Diagnostic run recorded yet." },
    db_size_bytes: 68 * 1024 * 1024,
    service_running: true,
    burst_events_24h: 2,
    burst_seconds_24h: 45,
    collector_warnings: []
  };
}

export function createDemoLiveEvents(): LiveEventEntry[] {
  const now = Date.now();
  return [
    {
      id: "demo-wer-1",
      log_name: "Application",
      provider: "Windows Error Reporting",
      event_id: 1001,
      level: "critical",
      ts_epoch_ms: now - 120_000,
      title: "WER • LiveKernelEvent (GPU / Driver Hang)",
      message: "Fault bucket, Event Name: LiveKernelEvent, P1: 141, P2: ffffc9041a882010"
    },
    {
      id: "demo-app-2",
      log_name: "Application",
      provider: "Application Error",
      event_id: 1000,
      level: "warning",
      ts_epoch_ms: now - 360_000,
      title: "AppCrash • SampleApp.exe",
      message: "Faulting application name: SampleApp.exe, version: 1.4.6.0, Faulting module name: ntdll.dll"
    }
  ];
}

export function createDemoLiveFrame(): LiveTelemetryFrame {
  const now = Date.now();
  const cpu = Math.round(14 + Math.random() * 24);
  const ram = Math.round(46 + Math.random() * 8);
  const disk = Math.round(3 + Math.random() * 18);
  return {
    sample: {
      ts_epoch_ms: now,
      cpu_pct: cpu,
      ram_pct: ram,
      disk_queue_pct: disk,
      gpu_load_pct: Math.round(10 + Math.random() * 22),
      gpu_temp_c: Math.round(54 + Math.random() * 6),
      nvme_temp_c: 41,
      acpi_temp_c: null,
      sample_interval_ms: 1000,
      is_burst: false
    },
    disk_active_pct: disk,
    ram_used_gb: 15.2,
    ram_total_gb: 32,
    net_rx_kbps: Math.round(18 + Math.random() * 210),
    net_tx_kbps: Math.round(4 + Math.random() * 35),
    uptime_sec: 3940,
    top_processes: [
      { pid: 4120, name: "chrome.exe", ram_mb: 1840.2, is_hung: false },
      { pid: 8832, name: "Code.exe", ram_mb: 912.4, is_hung: false },
      { pid: 2140, name: "explorer.exe", ram_mb: 245.1, is_hung: false }
    ]
  };
}
