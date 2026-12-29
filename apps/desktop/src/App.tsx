import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  applyNetworkFix,
  applyNetworkFixBatch,
  checkForUpdate,
  clearHistory,
  closeHungApp,
  closeSelectedApps,
  deleteLearnedSolution,
  fetchDiskHealth,
  fetchDnsCatalog,
  fetchLiveEvents,
  fetchSnapshot,
  findLargeFiles,
  fixIncident,
  isTauriRuntime,
  loadSettings,
  openTaskManager,
  openUpdateUrl,
  readFullSmart,
  recordGuidedResolution,
  recycleUserFile,
  requestAdminRestart,
  revealInExplorer,
  runDiskCleanup,
  runDnsBenchmark,
  runMtuDiscovery,
  runNetworkProbe,
  runQuickTracert,
  runReachabilityCheck,
  runToolboxAction,
  saveLearnedSolution,
  saveSettings,
  scanDiskCleanup,
  scanRamRelief,
  startInternetPulseStream,
  startLiveEventsStream,
  startLiveTelemetryStream,
  startServiceAlertsStream,
  toggleMiniMonitor,
  triggerFastScan,
  triggerScan,
  undoNetworkFix,
  unresolveIssue
} from "./api/crashlens";
import { DEFAULT_SETTINGS } from "./api/demoData";
import { FlightChart, HealthGauge, LogoIcon, Sparkline } from "./components/Charts";
import { DiskHealthPage } from "./components/DiskHealthPage";
import { ExportModal } from "./components/ExportModal";
import { FixReportModal } from "./components/FixReportModal";
import { NetworkDoctorPage } from "./components/NetworkDoctorPage";
import { hasKnownAutoFix, RepairAssistantModal } from "./components/RepairAssistantModal";
import { SafeToolboxPanel } from "./components/SafeToolboxPanel";
import { SpaceRamModal } from "./components/SpaceRamModal";
import {
  IconCpu,
  IconDisk,
  IconDriver,
  IconExport,
  IconHome,
  IconMoon,
  IconNetwork,
  IconPulse,
  IconScan,
  IconSettings,
  IconSun,
  IconTimeline
} from "./components/Icons";
import { pick, TRANSLATIONS } from "./i18n/translations";
import type {
  AppSettings,
  Category,
  CleanupScanReport,
  DiagnosticSnapshot,
  DiskHealthReport,
  DnsBenchmarkReport,
  DnsProfile,
  DriverInfo,
  FixReport,
  Incident,
  InternetPulse,
  Language,
  LargeFileEntry,
  LearnedSolution,
  LiveEventEntry,
  LiveTelemetryFrame,
  LocalizedText,
  MtuDiscoveryReport,
  NetProbeReport,
  RamScanReport,
  ReachabilityReport,
  ResolvedMarker,
  Severity,
  TracertReport,
  UpdateCheckResult
} from "./types";
import { redactText } from "./utils/export";

type Page = "home" | "live" | "incidents" | "hardware" | "disks" | "drivers" | "network" | "perf" | "settings";

function pillForSeverity(s: Severity): string {
  return s === "critical" ? "cl-pill cl-pill-crit" : s === "warning" ? "cl-pill cl-pill-warn" : "cl-pill cl-pill-info";
}

function pillForCategory(c: Category): string {
  if (c === "hardware") return "cl-pill cl-pill-crit";
  if (c === "driver") return "cl-pill cl-pill-warn";
  if (c === "software") return "cl-pill cl-pill-info";
  if (c === "update") return "cl-pill cl-pill-teal";
  if (c === "network") return "cl-pill cl-pill-ok";
  return "cl-pill cl-pill-info";
}

function colorForScore(val: number): string {
  if (val >= 80) return "var(--cl-ok)";
  if (val >= 60) return "var(--cl-warn)";
  return "var(--cl-crit)";
}

function formatTime(ms: number, lang: "fa" | "en", withSec = false): string {
  try {
    return new Intl.DateTimeFormat(lang === "fa" ? "fa-IR" : "en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      ...(withSec ? { second: "2-digit" } : {})
    }).format(new Date(ms));
  } catch {
    return "";
  }
}

function formatUptime(sec: number, lang: "fa" | "en"): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return lang === "fa" ? `${h} ساعت و ${m} دقیقه` : `${h}h ${m}m`;
}

function formatRate(kbps: number): string {
  if (kbps >= 1024) return `${(kbps / 1024).toFixed(1)} MB/s`;
  return `${kbps.toFixed(0)} KB/s`;
}

function targetKeyForIncident(inc: Incident): string {
  if (inc.category === "network") return "net:stability";
  if (inc.suspect_module?.trim() && inc.category === "software") return `app:${inc.suspect_module.trim().toLowerCase()}`;
  if (inc.suspect_module?.trim() && inc.category === "driver") return `drv:${inc.suspect_module.trim().toLowerCase()}`;
  return `rule:${inc.rule_id}`;
}

function isResolved(inc: Incident, markers: ResolvedMarker[]): boolean {
  const key = targetKeyForIncident(inc);
  return markers.some((m) => m.target_key === key && inc.ts_epoch_ms <= m.fixed_at_ms);
}

function driverCodeHint(d: DriverInfo, lang: Language): string | null {
  const st = d.state ?? "unknown";
  const isMissing = Boolean(d.is_missing_driver || d.status_code === 28 || st === "missing");
  if (isMissing) return lang === "fa" ? "درایور نصب نیست" : "Driver not installed";
  if (d.has_error) {
    switch (d.status_code) {
      case 10:
        return lang === "fa" ? "دستگاه اجرا نشد" : "Device cannot start";
      case 22:
        return lang === "fa" ? "دستگاه غیرفعال است" : "Device is disabled";
      case 31:
        return lang === "fa" ? "خطا در بارگذاری وابستگی" : "Driver load failed";
      case 39:
        return lang === "fa" ? "درایور بارگذاری نشد" : "Cannot load driver";
      case 43:
        return lang === "fa" ? "گزارش خطای سخت‌افزار/درایور" : "Device reported error";
      default:
        return lang === "fa" ? `خطای پیکربندی (Code ${d.status_code})` : `Config error (Code ${d.status_code})`;
    }
  }
  return null;
}

function buildDriverIncident(d: DriverInfo): Incident {
  const st = d.state ?? "unknown";
  const isMissing = Boolean(d.is_missing_driver || d.status_code === 28 || st === "missing");
  const sigKnown = Boolean(d.signature_known);
  const isUnsigned = sigKnown && !d.is_signed;
  const code = isMissing ? 28 : d.status_code;
  const label = d.display_name || d.module_name || "Unknown driver";
  const codeTagFa = code !== 0 ? ` (Code ${code})` : isUnsigned ? " (بدون امضا)" : "";
  const codeTagEn = code !== 0 ? ` (Code ${code})` : isUnsigned ? " (Unsigned)" : "";

  let shortFa = "درایور نیازمند بررسی ایمن است.";
  let shortEn = "This driver needs a safe review.";
  let storyFa = "CrashLens فقط از ابزارهای رسمی ویندوز استفاده می‌کند و هرگز درایور غیررسمی نصب یا امضای درایورها را غیرفعال نمی‌کند.";
  let storyEn = "CrashLens uses official Windows tools only and never installs third-party driver packs or disables signature enforcement.";

  if (isMissing) {
    shortFa = "برای این دستگاه هنوز هیچ درایوری نصب نشده است (Code 28).";
    shortEn = "No driver is installed for this device yet (Code 28).";
    storyFa = `ویندوز دستگاه «${label}» را شناسایی کرده اما درایور سازگار برای آن نصب نیست. ابتدا اسکن مجدد PnP و سپس Windows Update (Optional updates) یا نصب‌کننده رسمی سازنده را بررسی کنید.`;
    storyEn = `Windows detected "${label}" but has no compatible driver installed. Try a PnP rescan first, then check Windows Update (Optional updates) or the official OEM installer.`;
  } else if (code === 10) {
    shortFa = "دستگاه نتوانست راه‌اندازی شود (Code 10).";
    shortEn = "This device failed to start (Code 10).";
    storyFa = `درایور «${label}» در هنگام راه‌اندازی متوقف شده است. این مشکل معمولاً از ناسازگاری نسخه درایور، فایل آسیب‌دیده یا مشکل تغذیه/اتصال سخت‌افزار ناشی می‌شود.`;
    storyEn = `The driver for "${label}" failed during startup. This usually points to an incompatible or corrupted driver version, or a hardware power/connection issue.`;
  } else if (code === 22) {
    shortFa = "این دستگاه در Device Manager غیرفعال شده است (Code 22).";
    shortEn = "This device is currently disabled in Device Manager (Code 22).";
    storyFa = `دستگاه «${label}» عمداً یا پس از خطا غیرفعال شده است (در آداپتورهای VPN مانند Fortinet این حالت ممکن است طبیعی باشد). اگر به آن نیاز دارید، فقط از Device Manager فعالش کنید.`;
    storyEn = `"${label}" is disabled (often intentional for virtual VPN adapters such as Fortinet). If you still need it, enable it safely from Device Manager.`;
  } else if (code === 31) {
    shortFa = "ویندوز نتوانست درایورهای موردنیاز این دستگاه را بارگذاری کند (Code 31).";
    shortEn = "Windows could not load the drivers required for this device (Code 31).";
    storyFa = `بارگذاری درایور «${label}» با شکست مواجه شد. به‌روزرسانی رسمی از Windows Update یا نصب مجدد نسخه سازگار سازنده بهترین راه حل ایمن است.`;
    storyEn = `Loading the driver for "${label}" failed. Updating through Windows Update or reinstalling a compatible official OEM driver is the safest fix.`;
  } else if (code === 39) {
    shortFa = isUnsigned
      ? "درایور بارگذاری نشد (Code 39) — فایل ممکن است خراب، قدیمی یا بدون امضای دیجیتال باشد."
      : "درایور بارگذاری نشد (Code 39) — فایل درایور ممکن است ناقص، خراب یا مسدود شده باشد.";
    shortEn = isUnsigned
      ? "Windows cannot load the driver (Code 39) — it may be corrupted, legacy, or unsigned."
      : "Windows cannot load the driver (Code 39) — it may be missing, corrupted, or blocked.";
    storyFa = `ویندوز نتوانست درایور «${label}» را اجرا کند. روی ویندوز ۱۱، درایورهای بدون امضا یا قدیمی ممکن است توسط Core Isolation (Memory Integrity) مسدود شوند. هرگز بررسی امضای درایور را غیرفعال نکنید؛ به‌جای آن نسخه امضاشده را از سازنده رسمی بگیرید.`;
    storyEn = `Windows could not load "${label}". On Windows 11, unsigned or legacy virtual drivers can be blocked by Core Isolation (Memory Integrity). Never disable driver signature enforcement — obtain a properly signed version from the official vendor instead.`;
  } else if (code === 43) {
    shortFa = "ویندوز این دستگاه را به دلیل گزارش مشکل متوقف کرده است (Code 43).";
    shortEn = "Windows stopped this device because it reported problems (Code 43).";
    storyFa = `دستگاه «${label}» به ویندوز خطا اعلام کرده است. ابتدا کابل/اتصال (در صورت اکسترنال بودن) را چک کنید، سپس درایور رسمی را از Windows Update یا سایت سازنده به‌روزرسانی کنید.`;
    storyEn = `"${label}" reported a problem to Windows. Check physical connections if external, then update to the official driver from Windows Update or the hardware vendor.`;
  } else if (d.has_error) {
    shortFa = `این دستگاه خطای پیکربندی ویندوز گزارش کرده است (Code ${code}).`;
    shortEn = `This device reported Windows configuration error Code ${code}.`;
    storyFa = `ویندوز برای «${label}» کد خطای ${code} ثبت کرده است. وضعیت دقیق را در Device Manager ببینید و در صورت نیاز از ابزارهای رسمی ویندوز برای بازبینی یا به‌روزرسانی استفاده کنید.`;
    storyEn = `Windows reported error Code ${code} for "${label}". Check the exact status message in Device Manager and update using official Windows sources if needed.`;
  } else if (d.linked_incident_ids.length > 0) {
    shortFa = `این درایور در ${d.linked_incident_ids.length} حادثه/کرش ثبت‌شده دیده شده است.`;
    shortEn = `This driver module was referenced in ${d.linked_incident_ids.length} recorded incident(s).`;
    storyFa = `نام ماژول «${d.module_name || label}» در گزارش خطای ثبت‌شده (${d.linked_incident_ids.join(", ")}) آمده است. پیش از به‌روزرسانی درایور، بکاپ ایمن بگیرید.`;
    storyEn = `The module "${d.module_name || label}" appeared in recorded incident(s) (${d.linked_incident_ids.join(", ")}). Back up drivers before applying an official update.`;
  } else if (isUnsigned) {
    shortFa = "این درایور طبق Win32_PnPSignedDriver امضای دیجیتال تأییدشده ندارد.";
    shortEn = "Win32_PnPSignedDriver reports this driver is not digitally signed.";
    storyFa = `درایور «${label}» بدون امضا گزارش شده است. ناشر را بررسی کنید و در صورت امکان نسخه امضاشده (WHQL) را از سازنده رسمی نصب کنید. بررسی امضای درایورها را هرگز غیرفعال نکنید.`;
    storyEn = `"${label}" is reported as unsigned. Verify its publisher and prefer a WHQL-signed update from the official vendor. Never disable Windows driver signature enforcement.`;
  }

  const evidence: LocalizedText[] = [
    { fa: `دستگاه / درایور: ${label}`, en: `Device / Driver: ${label}` },
    ...(d.module_name ? [{ fa: `فایل ماژول: ${d.module_name}`, en: `Module file: ${d.module_name}` }] : []),
    { fa: `سازنده / ارائه‌دهنده: ${d.provider || "Unknown"}`, en: `Provider: ${d.provider || "Unknown"}` },
    ...(d.version ? [{ fa: `نسخه فعلی: ${d.version}`, en: `Driver version: ${d.version}` }] : []),
    ...(d.driver_date ? [{ fa: `تاریخ درایور: ${d.driver_date}`, en: `Driver date: ${d.driver_date}` }] : []),
    {
      fa: `وضعیت امضا: ${sigKnown ? (d.is_signed ? "امضاشده" : "بدون امضا") : "بررسی نشده"}`,
      en: `Signature: ${sigKnown ? (d.is_signed ? "Signed" : "Unsigned") : "Unverified"}`
    },
    ...(code !== 0
      ? [{ fa: `کد خطای ConfigManager: Code ${code}`, en: `ConfigManagerErrorCode: Code ${code}` }]
      : []),
    ...(d.linked_incident_ids.length > 0
      ? [{ fa: `حوادث مرتبط: ${d.linked_incident_ids.join(", ")}`, en: `Linked incidents: ${d.linked_incident_ids.join(", ")}` }]
      : [])
  ];

  const fixSteps: LocalizedText[] = isMissing
    ? [
        { fa: "اجرای اسکن مجدد سخت‌افزار و درایورها با دستور رسمی: pnputil /scan-devices", en: "Run official PnP rescan: pnputil /scan-devices" },
        { fa: "باز کردن Device Manager با دستور devmgmt.msc و بررسی دستگاه دارای علامت زرد (Code 28) ← Update driver", en: "Open Device Manager (devmgmt.msc), locate the Code 28 device, and select Update driver" },
        { fa: "مراجعه به Settings → Windows Update → Advanced options → Optional updates → Driver updates", en: "Check Settings → Windows Update → Advanced options → Optional updates → Driver updates" },
        { fa: "پیش از نصب هر درایور جدید از سازنده اصلی، از بخش Safe Toolbox یک بکاپ درایور بگیرید", en: "Take a driver backup in Safe Toolbox before installing any official vendor driver" }
      ]
    : code === 22
    ? [
        { fa: "ابتدا مطمئن شوید این دستگاه (مثلاً آداپتور VPN) عمداً غیرفعال نشده است.", en: "Confirm first whether this device (e.g., VPN adapter) was intentionally disabled." },
        { fa: "اگر به آن نیاز دارید: devmgmt.msc ← کلیک راست روی دستگاه ← Enable device", en: "If you need it: open devmgmt.msc → right-click the device → Enable device" },
        { fa: "اگر پس از فعال‌سازی باز هم خطا داد، نرم‌افزار/درایور رسمی سازنده را تعمیر یا دوباره نصب کنید.", en: "If it fails after enabling, repair or reinstall from the official vendor installer." },
        { fa: "برای بازبینی مجدد PnP می‌توانید دستور رسمی pnputil /scan-devices را اجرا کنید.", en: "Run official pnputil /scan-devices to re-enumerate PnP hardware." }
      ]
    : code === 39
    ? [
        { fa: "هشدار امنیتی: هرگز بررسی امضای درایور (Driver Signature Enforcement) را غیرفعال نکنید.", en: "Safety rule: never disable Windows Driver Signature Enforcement." },
        { fa: "باز کردن Device Manager (devmgmt.msc) و بررسی پیام دقیق بخش Device status و مسیر فایل درایور.", en: "Open Device Manager (devmgmt.msc) to review the exact Device status message and driver details." },
        { fa: "اگر درایور قدیمی/مجازی بدون امضا است، تنظیم Core Isolation / Memory Integrity را در Windows Security → Device Security بررسی کنید و نسخه امضاشده رسمی سازنده را جایگزین نمایید.", en: "If it is a legacy/virtual unsigned driver, check Core Isolation / Memory Integrity under Windows Security → Device Security and obtain a properly signed version from the official vendor." },
        { fa: "بررسی Settings → Windows Update → Advanced options → Optional updates → Driver updates و سپس pnputil /scan-devices (پس از گرفتن بکاپ درایور در Safe Toolbox).", en: "Check Settings → Windows Update → Advanced options → Optional updates → Driver updates, back up drivers in Safe Toolbox, and run pnputil /scan-devices." }
      ]
    : [
        { fa: "باز کردن Device Manager (devmgmt.msc) برای بررسی جزئیات وضعیت و رویدادهای دستگاه.", en: "Open Device Manager (devmgmt.msc) to inspect the device status and event log details." },
        { fa: "گرفتن بکاپ درایورها از بخش Safe Toolbox پیش از هرگونه تغییر یا به‌روزرسانی.", en: "Create a driver backup in Safe Toolbox before making any driver changes." },
        { fa: "بررسی Settings → Windows Update → Advanced options → Optional updates → Driver updates یا دریافت نسخه امضاشده فقط از سایت رسمی سازنده.", en: "Check Settings → Windows Update → Advanced options → Optional updates → Driver updates, or use an official signed vendor driver." },
        { fa: "اجرای اسکن مجدد رسمی سخت‌افزار با pnputil /scan-devices (در حالت ادمین با دکمه رفع خودکار).", en: "Run official hardware rescan via pnputil /scan-devices (available in Auto-Fix with admin approval)." }
      ];

  return {
    id: `drv-action-${d.module_name || d.display_name}-${code}`,
    ts_epoch_ms: Date.now(),
    severity: "warning",
    category: "driver",
    confidence: isMissing ? 95 : d.has_error ? 90 : d.linked_incident_ids.length > 0 ? 80 : 75,
    split: [{ category: "driver", pct: 100 }],
    occurrence_30d: Math.max(1, d.linked_incident_ids.length),
    rule_id: "WIN-DRV-RESCAN",
    title: {
      fa: `بررسی درایور: ${label}${codeTagFa}`,
      en: `Review Driver: ${label}${codeTagEn}`
    },
    short_reason: { fa: shortFa, en: shortEn },
    story: { fa: storyFa, en: storyEn },
    change_context: {
      fa: d.provider ? `سازنده ثبت‌شده: ${d.provider}` : "اطلاعات از API رسمی Windows CIM/PnP خوانده شده است.",
      en: d.provider ? `Reported provider: ${d.provider}` : "Read directly from official Windows CIM/PnP APIs."
    },
    evidence,
    fix_steps: fixSteps,
    bugcheck_hex: null,
    bugcheck_name: null,
    suspect_module: d.module_name || null,
    raw_events: [],
    dump: null,
    flight_samples: []
  };
}

interface EarlyWarning {
  id: string;
  severity: Severity;
  domain: string;
  title: string;
  oneLine: string;
  targetPage: Page;
  incident?: Incident;
  netFixId?: string;
  hungPid?: number;
  hungName?: string;
  spaceTab?: "ram" | "disk";
}

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [snapshot, setSnapshot] = useState<DiagnosticSnapshot | null>(null);
  const [deepScanning, setDeepScanning] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [windowHours, setWindowHours] = useState<24 | 168 | 720>(24);
  const [fixingId, setFixingId] = useState<string | null>(null);
  const [activeReport, setActiveReport] = useState<FixReport | null>(null);
  const [resolvedMarkers, setResolvedMarkers] = useState<ResolvedMarker[]>([]);
  const [fixReports, setFixReports] = useState<FixReport[]>([]);
  const [learnedSolutions, setLearnedSolutions] = useState<LearnedSolution[]>([]);
  const [assistantIncident, setAssistantIncident] = useState<Incident | null>(null);
  const [showResolvedTab, setShowResolvedTab] = useState(false);
  const [showToolboxTab, setShowToolboxTab] = useState(false);
  const [toolboxBusy, setToolboxBusy] = useState<string | null>(null);
  const [largeFiles, setLargeFiles] = useState<LargeFileEntry[]>([]);
  const [largeScanning, setLargeScanning] = useState(false);
  const [tracert, setTracert] = useState<TracertReport | null>(null);
  const [tracertRunning, setTracertRunning] = useState(false);
  const [page, setPage] = useState<Page>("home");
  const [selectedId, setSelectedId] = useState<string>("");
  const [catFilter, setCatFilter] = useState<Category | "all">("all");
  const [query, setQuery] = useState("");
  const [driverFilter, setDriverFilter] = useState<"all" | "running" | "missing" | "stopped" | "signed_ok" | "unsigned" | "error" | "unknown">("all");
  const [driverQuery, setDriverQuery] = useState("");
  const [scanning, setScanning] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const [toast, setToast] = useState("");
  const [mode, setMode] = useState<"simple" | "expert">("simple");
  const [mobileDetail, setMobileDetail] = useState(false);

  // Live 1-second telemetry & event watcher state
  const [liveFrame, setLiveFrame] = useState<LiveTelemetryFrame | null>(null);
  const [cpuHist, setCpuHist] = useState<number[]>([]);
  const [ramHist, setRamHist] = useState<number[]>([]);
  const [diskHist, setDiskHist] = useState<number[]>([]);
  const [gpuTempHist, setGpuTempHist] = useState<number[]>([]);
  const [liveEvents, setLiveEvents] = useState<LiveEventEntry[]>([]);
  const [liveLevelFilter, setLiveLevelFilter] = useState<"all" | Severity>("all");
  const [liveLogFilter, setLiveLogFilter] = useState<"all" | "System" | "Application" | "WER">("all");
  const [liveQuery, setLiveQuery] = useState("");
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);
  const [expandedIssueId, setExpandedIssueId] = useState<string | null>(null);
  const [newEventsCount, setNewEventsCount] = useState(0);
  const [refreshingEvents, setRefreshingEvents] = useState(false);

  // Integrated Internet & Network Doctor (Arahox + FilterCheck) + live pulse
  const [internetPulse, setInternetPulse] = useState<InternetPulse | null>(null);
  const [netReport, setNetReport] = useState<NetProbeReport | null>(null);
  const [netScanning, setNetScanning] = useState(false);
  const [netFixingKey, setNetFixingKey] = useState<string | null>(null);
  const [reachability, setReachability] = useState<ReachabilityReport | null>(null);
  const [reachScanning, setReachScanning] = useState(false);
  const [hideHomeIp, setHideHomeIp] = useState(true);
  const [dnsCatalog, setDnsCatalog] = useState<DnsProfile[]>([]);
  const [dnsBenchmark, setDnsBenchmark] = useState<DnsBenchmarkReport | null>(null);
  const [dnsBenchmarking, setDnsBenchmarking] = useState(false);
  const [mtuReport, setMtuReport] = useState<MtuDiscoveryReport | null>(null);
  const [mtuRunning, setMtuRunning] = useState(false);

  // CrystalDiskInfo-inspired Disk Health Monitor
  const [diskReport, setDiskReport] = useState<DiskHealthReport | null>(null);
  const [diskScanning, setDiskScanning] = useState(false);
  const [diskError, setDiskError] = useState("");
  const [smartLoading, setSmartLoading] = useState(false);

  // RAM Relief & Disk Space Cleanup Assistant
  const [spaceRamTab, setSpaceRamTab] = useState<"ram" | "disk" | null>(null);
  const [ramReport, setRamReport] = useState<RamScanReport | null>(null);
  const [cleanupReport, setCleanupReport] = useState<CleanupScanReport | null>(null);
  const [ramScanLoading, setRamScanLoading] = useState(false);
  const [cleanupScanLoading, setCleanupScanLoading] = useState(false);
  const [spaceRamBusy, setSpaceRamBusy] = useState(false);
  const [recyclingPath, setRecyclingPath] = useState<string | null>(null);
  const [showAllWarnings, setShowAllWarnings] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null);
  const [updateChecking, setUpdateChecking] = useState(false);

  const toastTimerRef = useRef<number | null>(null);
  const langRef = useRef(settings.language);
  const scanSeqRef = useRef(0);
  langRef.current = settings.language;

  const showToast = (msg: string) => {
    setToast(msg);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast("");
      toastTimerRef.current = null;
    }, 3000);
  };

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    };
  }, []);

  const mergeLiveEvents = (prev: LiveEventEntry[], incoming: LiveEventEntry[]): LiveEventEntry[] => {
    const seen = new Set(prev.map((p) => p.id));
    const unique = incoming.filter((f) => !seen.has(f.id));
    if (unique.length === 0) return prev;
    return [...unique, ...prev].sort((a, b) => b.ts_epoch_ms - a.ts_epoch_ms).slice(0, 200);
  };

  const runInitialPipeline = (hours = windowHours) => {
    const seq = ++scanSeqRef.current;
    setLoadError("");
    // Phase 1 (< 0.5s): native wevtutil events + WER + AppCrash + GPU NVML + processes.
    triggerFastScan(hours)
      .then((fast) => {
        if (seq !== scanSeqRef.current) return;
        setSnapshot((prev) => (prev && prev.drivers.length > 0 ? prev : fast));
        if (fast.live_events?.length) setLiveEvents((prev) => mergeLiveEvents(prev, fast.live_events));
        if (fast.resolved_markers) setResolvedMarkers(fast.resolved_markers);
        if (fast.fix_reports) setFixReports(fast.fix_reports);
        if (fast.learned_solutions) setLearnedSolutions(fast.learned_solutions);
        if (fast.incidents[0]) setSelectedId((cur) => cur || fast.incidents[0].id);
      })
      .catch((err) => {
        if (seq !== scanSeqRef.current) return;
        setLoadError(err instanceof Error ? err.message : String(err));
      });

    // Also pull live logs immediately in parallel (< 200ms).
    fetchLiveEvents(false)
      .then((evs) => {
        if (evs.length) setLiveEvents((prev) => mergeLiveEvents(prev, evs));
      })
      .catch(() => {});

    // Phase 2 (background): full SMART + all drivers + updates + boot + startup.
    setDeepScanning(true);
    triggerScan(hours)
      .then((full) => {
        if (seq !== scanSeqRef.current) return;
        setSnapshot(full);
        if (full.live_events?.length) setLiveEvents((prev) => mergeLiveEvents(prev, full.live_events));
        if (full.resolved_markers) setResolvedMarkers(full.resolved_markers);
        if (full.fix_reports) setFixReports(full.fix_reports);
        if (full.learned_solutions) setLearnedSolutions(full.learned_solutions);
        if (full.incidents[0]) setSelectedId((cur) => cur || full.incidents[0].id);
      })
      .catch((err) => {
        if (seq !== scanSeqRef.current) return;
        const msg = err instanceof Error ? err.message : String(err);
        setLoadError((prev) => prev || msg);
      })
      .finally(() => {
        if (seq === scanSeqRef.current) setDeepScanning(false);
      });
  };

  useEffect(() => {
    loadSettings()
      .then((st) => {
        setSettings(st);
        setMode(st.default_mode);
      })
      .catch(() => {});

    // Show cached snapshot instantaneously if valid, while always refreshing fast + deep.
    fetchSnapshot()
      .then((cached) => {
        setSnapshot(cached);
        if (cached.live_events?.length) setLiveEvents(cached.live_events);
        if (cached.resolved_markers) setResolvedMarkers(cached.resolved_markers);
        if (cached.fix_reports) setFixReports(cached.fix_reports);
        if (cached.learned_solutions) setLearnedSolutions(cached.learned_solutions);
        if (cached.incidents[0]) setSelectedId((cur) => cur || cached.incidents[0].id);
      })
      .catch(() => {});

    runInitialPipeline(24);
    fetchDnsCatalog().then(setDnsCatalog).catch(() => {});
    handleRunNetProbe();
    handleRunReachability();
    handleFetchDiskHealth();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Real-time 1s telemetry stream (starts immediately even during initial scan!)
  useEffect(() => {
    const stopTel = startLiveTelemetryStream((frame) => {
      setLiveFrame(frame);
      setCpuHist((prev) => [...prev.slice(-29), frame.sample.cpu_pct]);
      setRamHist((prev) => [...prev.slice(-29), frame.sample.ram_pct]);
      setDiskHist((prev) => [...prev.slice(-29), frame.disk_active_pct]);
      if (frame.sample.gpu_temp_c !== null) {
        setGpuTempHist((prev) => [...prev.slice(-29), frame.sample.gpu_temp_c as number]);
      }
    });
    const stopEv = startLiveEventsStream((fresh) => {
      setLiveEvents((prev) => {
        const seen = new Set(prev.map((p) => p.id));
        const unique = fresh.filter((f) => !seen.has(f.id));
        if (unique.length === 0) return prev;
        setNewEventsCount((c) => c + unique.length);
        return [...unique, ...prev].slice(0, 200);
      });
    });
    const stopNet = startInternetPulseStream((p) => setInternetPulse(p));
    const stopAlerts = startServiceAlertsStream((alerts) => {
      if (alerts[0]) {
        showToast(pick(alerts[0].title, langRef.current));
      }
    });
    return () => {
      stopTel();
      stopEv();
      stopNet();
      stopAlerts();
    };
  }, []);

  useEffect(() => {
    if (!settings) return;
    document.documentElement.lang = settings.language;
    document.documentElement.dir = settings.language === "fa" ? "rtl" : "ltr";
    document.documentElement.setAttribute("data-theme", settings.theme);
  }, [settings]);

  const lang = settings.language;
  const tr = TRANSLATIONS[lang];

  const updateSettings = (next: AppSettings) => {
    setSettings(next);
    saveSettings(next).catch(() => {});
  };

  const nowMinute = Math.floor(Date.now() / 60_000) * 60_000;
  const windowCutoffMs = nowMinute - windowHours * 3_600_000;
  const windowLabel =
    windowHours === 24
      ? lang === "fa" ? "۲۴ ساعت گذشته" : "Last 24h"
      : windowHours === 168
      ? lang === "fa" ? "۷ روز گذشته" : "Last 7d"
      : lang === "fa" ? "۳۰ روز گذشته" : "Last 30d";

  // Active incidents filtered by selected time window AND hiding resolved issues (unless recurred after fix).
  const activeIncidents = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.incidents.filter(
      (i) => i.ts_epoch_ms >= windowCutoffMs && !isResolved(i, resolvedMarkers)
    );
  }, [snapshot, windowCutoffMs, resolvedMarkers]);

  const resolvedIncidents = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.incidents.filter((i) => isResolved(i, resolvedMarkers));
  }, [snapshot, resolvedMarkers]);

  const filteredIncidents = useMemo(() => {
    const base = showResolvedTab ? resolvedIncidents : activeIncidents;
    const q = query.trim().toLowerCase();
    return base.filter((i) => {
      if (catFilter !== "all" && i.category !== catFilter) return false;
      if (!q) return true;
      return (
        i.title.fa.toLowerCase().includes(q) ||
        i.title.en.toLowerCase().includes(q) ||
        i.story.fa.toLowerCase().includes(q) ||
        i.story.en.toLowerCase().includes(q) ||
        (i.suspect_module ?? "").toLowerCase().includes(q) ||
        (i.bugcheck_hex ?? "").toLowerCase().includes(q)
      );
    });
  }, [showResolvedTab, resolvedIncidents, activeIncidents, catFilter, query]);

  const windowLiveEvents = useMemo(() => {
    return liveEvents.filter((ev) => ev.ts_epoch_ms >= windowCutoffMs);
  }, [liveEvents, windowCutoffMs]);

  const filteredLiveEvents = useMemo(() => {
    const q = liveQuery.trim().toLowerCase();
    return windowLiveEvents.filter((ev) => {
      if (liveLevelFilter !== "all" && ev.level !== liveLevelFilter) return false;
      if (liveLogFilter === "WER" && !ev.provider.includes("Windows Error Reporting")) return false;
      if (liveLogFilter === "System" && ev.log_name !== "System") return false;
      if (liveLogFilter === "Application" && ev.log_name !== "Application") return false;
      if (!q) return true;
      return (
        ev.title.toLowerCase().includes(q) ||
        ev.provider.toLowerCase().includes(q) ||
        ev.message.toLowerCase().includes(q) ||
        String(ev.event_id).includes(q)
      );
    });
  }, [windowLiveEvents, liveLevelFilter, liveLogFilter, liveQuery]);

  const windowWerCount = useMemo(
    () =>
      activeIncidents.filter((i) => i.rule_id.startsWith("WIN-WER-") && i.severity !== "info").length,
    [activeIncidents]
  );
  const windowLkeCount = useMemo(
    () =>
      activeIncidents.filter((i) => i.rule_id.startsWith("WIN-WER-LKE-")).length,
    [activeIncidents]
  );
  const windowNetCount = useMemo(() => {
    if (!snapshot) return 0;
    return snapshot.network_events.filter((e) => e.ts_epoch_ms >= windowCutoffMs).length;
  }, [snapshot, windowCutoffMs]);

  // Unified All-Domain Issue List (Internet + DNS + Network + Hardware + Drivers + Software)
  // Click any row -> 1 ultra-simple line + direct "رفع ایراد" button!
  const earlyWarnings = useMemo<EarlyWarning[]>(() => {
    if (!snapshot || !settings) return [];
    const list: EarlyWarning[] = [];

    // 1. Live Internet / DNS / Proxy / Firewall / TLS / Service findings from network-doctor!
    for (const f of netReport?.findings ?? []) {
      if (f.level !== "error" && f.level !== "warning") continue;
      const isDns = f.key.includes("dns") || f.key === "nrpt" || f.key === "hosts";
      const isNet = !isDns;
      list.push({
        id: `net-${f.key}`,
        severity: f.level === "error" ? "critical" : "warning",
        domain: isDns
          ? "DNS"
          : f.key === "tls" || f.key === "http-ncsi" || f.key === "ping" || f.key === "tcp"
          ? lang === "fa" ? "اینترنت" : "Internet"
          : lang === "fa" ? "شبکه" : "Network",
        title: pick(f.title, lang),
        oneLine: pick(f.summary, lang),
        targetPage: "network",
        netFixId: f.fix_id ?? (isNet ? "flush-dns" : "fix-dns-smart")
      });
    }

    // 2. Real hung windows (Task-Manager-grade verified, zero Default IME false positives)
    const procs = liveFrame?.top_processes ?? snapshot.top_processes ?? [];
    const hung = procs.filter((p) => p.is_hung);
    for (const h of hung.slice(0, 2)) {
      list.push({
        id: `warn-hung-${h.pid}`,
        severity: "critical",
        domain: lang === "fa" ? "نرم‌افزار" : "Software",
        title: lang === "fa" ? `برنامه هنگ‌کرده: ${h.name}` : `Not Responding: ${h.name}`,
        oneLine:
          lang === "fa"
            ? `پنجره ${h.name} قفل شده و به کلیک پاسخ نمی‌دهد.`
            : `${h.name} window stopped responding to clicks.`,
        targetPage: "live",
        hungPid: h.pid,
        hungName: h.name
      });
    }

    // 3. Hardware pressure & thermal risks
    const gpuTemp = liveFrame?.sample.gpu_temp_c ?? null;
    if (gpuTemp !== null && gpuTemp >= settings.notifications.gpu_temp_threshold_c) {
      list.push({
        id: "warn-gpu-temp",
        severity: gpuTemp >= 88 ? "critical" : "warning",
        domain: lang === "fa" ? "سخت‌افزار" : "Hardware",
        title: lang === "fa" ? `دمای بالای گرافیک (${gpuTemp}°C)` : `High GPU Temp (${gpuTemp}°C)`,
        oneLine:
          lang === "fa"
            ? "دمای کارت گرافیک بالاست؛ فن و گردش هوای کیس/لپ‌تاپ را چک کنید."
            : "GPU is running hot — check cooling fans and airflow.",
        targetPage: "hardware"
      });
    }
    const liveRamPct = liveFrame?.sample.ram_pct ?? 0;
    if (liveRamPct >= 88) {
      list.push({
        id: "warn-ram",
        severity: liveRamPct >= 95 ? "critical" : "warning",
        domain: lang === "fa" ? "رم (RAM)" : "RAM",
        title:
          liveRamPct >= 95
            ? lang === "fa" ? `پر شدن بحرانی رم (${liveRamPct.toFixed(0)}%)` : `Critical RAM Usage (${liveRamPct.toFixed(0)}%)`
            : lang === "fa" ? `پر شدن رم (${liveRamPct.toFixed(0)}%)` : `High RAM Usage (${liveRamPct.toFixed(0)}%)`,
        oneLine:
          lang === "fa"
            ? "حافظه رم تقریباً پر است — می‌توانید خودتان در Task Manager ببندید یا برنامه‌های غیرضروری را تیک بزنید تا من ببندم."
            : "Memory is nearly full — close apps yourself in Task Manager or pick unneeded apps for CrashLens to close.",
        targetPage: "live",
        spaceTab: "ram"
      });
    }

    // 4. Grouped recurring software crashes (e.g. Check.exe / Windscribe.exe)
    const appMap = new Map<string, { cnt: number; sample: Incident }>();
    for (const inc of activeIncidents) {
      if (inc.category === "software" && inc.suspect_module && inc.severity !== "info") {
        const cur = appMap.get(inc.suspect_module);
        if (cur) cur.cnt += 1;
        else appMap.set(inc.suspect_module, { cnt: 1, sample: inc });
      }
    }
    for (const [app, info] of appMap.entries()) {
      if (info.cnt >= 2) {
        list.push({
          id: `warn-app-${app}`,
          severity: info.cnt >= 4 ? "critical" : "warning",
          domain: lang === "fa" ? "نرم‌افزار" : "Software",
          title:
            lang === "fa"
              ? `کرش تکراری ${app} (${info.cnt} بار در ${windowLabel})`
              : `${app} crashed ${info.cnt}× (${windowLabel})`,
          oneLine:
            lang === "fa"
              ? `برنامه ${app} چند بار بسته شده؛ کش و فایل‌های کرش آن را پاک می‌کنیم.`
              : `${app} crashed repeatedly — we can clear its stale dumps and temp cache.`,
          targetPage: "incidents",
          incident: info.sample
        });
      }
    }

    // 5. Deduplicated WER reports (active vs stale queue)
    const sampleWer = activeIncidents.find((i) => i.rule_id.startsWith("WIN-WER-") && i.severity !== "info");
    if (sampleWer && windowWerCount > 0) {
      const hasRealWerCrit = activeIncidents.some(
        (i) => i.rule_id.startsWith("WIN-WER-") && i.severity === "critical"
      );
      const uniqueNonEmptyWer = activeIncidents.filter(
        (i) => i.rule_id.startsWith("WIN-WER-") && i.severity !== "info"
      ).length;
      list.push({
        id: "warn-wer",
        severity: hasRealWerCrit ? "critical" : "warning",
        domain: lang === "fa" ? "ویندوز" : "Windows",
        title: hasRealWerCrit
          ? lang === "fa"
            ? `${uniqueNonEmptyWer} خطای کرنل/گرافیک (${windowLkeCount} LKE)`
            : `${uniqueNonEmptyWer} Active Kernel/GPU Report(s)`
          : lang === "fa"
            ? `${uniqueNonEmptyWer} گزارش قدیمی در صف ویندوز (WER Queue)`
            : `${uniqueNonEmptyWer} Stale Queued WER Report(s)`,
        oneLine: hasRealWerCrit
          ? lang === "fa"
            ? "ویندوز یک خطای واقعی هسته یا گرافیک ثبت کرده که قابل بررسی و ترمیم اولیه است."
            : "Windows logged a real kernel/driver event ready for initial cleanup."
          : lang === "fa"
            ? "گزارش‌های قدیمی در صف ارسال ویندوز مانده‌اند و خطای جدید امروز نیستند — با یک کلیک پاک می‌شوند."
            : "Old queued reports re-logged on boot — click Fix to clean the WER queue.",
        targetPage: "incidents",
        incident: sampleWer
      });
    }

    // 6. Real Windows network/DNS event warnings
    const sampleNet = activeIncidents.find((i) => i.category === "network");
    if (windowNetCount >= 3 && sampleNet) {
      list.push({
        id: "warn-net",
        severity: "warning",
        domain: lang === "fa" ? "شبکه" : "Network",
        title:
          lang === "fa"
            ? `${windowNetCount} هشدار واقعی قطع/DNS در ${windowLabel}`
            : `${windowNetCount} Real Network/DNS Warnings (${windowLabel})`,
        oneLine:
          lang === "fa"
            ? "ارتباط وای‌فای یا DNS چند بار دچار وقفه شده؛ با ریست کش DNS و شبکه برطرف می‌شود."
            : "Wi-Fi or DNS timed out repeatedly — fix flushes DNS and resets Winsock.",
        targetPage: "network",
        netFixId: "fix-dns-smart"
      });
    }

    // 7. Disk SMART / health / temperature / free-space risks (CrystalDiskInfo-style)
    let addedDiskWarn = false;
    for (const d of diskReport?.drives ?? []) {
      const hot = d.temp_c !== null && d.temp_c >= 65;
      if (d.verdict === "bad" || d.verdict === "caution" || hot) {
        addedDiskWarn = true;
        list.push({
          id: `warn-disk-${d.device_id}`,
          severity: d.verdict === "bad" || (d.temp_c ?? 0) >= 75 ? "critical" : "warning",
          domain: lang === "fa" ? "دیسک" : "Disk",
          title:
            d.verdict === "bad"
              ? lang === "fa" ? `وضعیت بحرانی دیسک: ${d.model}` : `Bad Disk Health: ${d.model}`
              : hot
              ? lang === "fa" ? `دمای بالای دیسک ${d.model} (${d.temp_c?.toFixed(0)}°C)` : `Hot Disk ${d.model} (${d.temp_c?.toFixed(0)}°C)`
              : lang === "fa" ? `هشدار سلامت دیسک: ${d.model}` : `Disk Caution: ${d.model}`,
          oneLine:
            lang === "fa"
              ? "وضعیت SMART دیسک نیاز به بررسی دارد؛ از اطلاعات مهم بکاپ بگیرید و اسکن آنلاین دیسک را بزنید."
              : "SMART indicates wear, errors, or high temp — back up data and run online disk scan.",
          targetPage: "disks",
          incident: {
            id: `synth-disk-scan-${d.device_id}`,
            ts_epoch_ms: Date.now(),
            severity: d.verdict === "bad" ? "critical" : "warning",
            category: "hardware",
            confidence: 92,
            split: [{ category: "hardware", pct: 92 }],
            occurrence_30d: 1,
            rule_id: "WIN-DISK-0154",
            title: { fa: `بررسی سلامت دیسک ${d.model}`, en: `Disk Health Check (${d.model})` },
            short_reason: { fa: "هشدار SMART یا دما در دیسک شناسایی شد.", en: "SMART warning or high temperature detected." },
            story: { fa: "", en: "" },
            change_context: { fa: "", en: "" },
            evidence: [],
            fix_steps: [],
            bugcheck_hex: null,
            bugcheck_name: null,
            suspect_module: null,
            raw_events: [],
            dump: null,
            flight_samples: []
          }
        });
      }
    }
    for (const p of diskReport?.partitions ?? []) {
      if (p.used_pct >= 88) {
        list.push({
          id: `warn-part-${p.letter}`,
          severity: p.used_pct >= 95 ? "critical" : "warning",
          domain: lang === "fa" ? "فضای دیسک" : "Disk Space",
          title:
            lang === "fa"
              ? `فضای درایو ${p.letter} رو به اتمام است (${p.free_gb.toFixed(1)} GB آزاد)`
              : `Drive ${p.letter} almost full (${p.free_gb.toFixed(1)} GB free)`,
          oneLine:
            lang === "fa"
              ? `درایو ${p.letter} ${p.used_pct.toFixed(0)}٪ پر شده؛ با پاک‌سازی فایل‌های موقت ایمن یا ارسال فایل‌های بزرگ به سطل زباله فضا آزاد کنید.`
              : `Drive ${p.letter} is ${p.used_pct.toFixed(0)}% full — clean safe cache or recycle large files to free space.`,
          targetPage: "disks",
          spaceTab: "disk"
        });
      }
    }
    const badDisk = !addedDiskWarn
      ? snapshot.disks.find(
          (d) => (d.health_pct !== null && d.health_pct < 80) || (d.media_errors ?? 0) > 0
        )
      : undefined;
    if (badDisk) {
      list.push({
        id: "warn-disk",
        severity: "critical",
        domain: lang === "fa" ? "سخت‌افزار" : "Hardware",
        title: lang === "fa" ? `هشدار سلامت دیسک: ${badDisk.model}` : `Disk Risk: ${badDisk.model}`,
        oneLine:
          lang === "fa"
            ? "سلامت دیسک افت کرده است؛ از فایل‌های مهم بکاپ بگیرید و اسکن آنلاین دیسک را اجرا کنید."
            : "SMART shows wear or errors — back up files and run online disk check.",
        targetPage: "disks",
        incident: {
          id: "synth-disk-scan",
          ts_epoch_ms: Date.now(),
          severity: "critical",
          category: "hardware",
          confidence: 90,
          split: [{ category: "hardware", pct: 90 }],
          occurrence_30d: 1,
          rule_id: "WIN-DISK-0154",
          title: { fa: `بررسی سلامت دیسک ${badDisk.model}`, en: `Disk Health Check (${badDisk.model})` },
          short_reason: { fa: "خطای سلامت یا رسانه در دیسک شناسایی شد.", en: "SMART wear or media error detected." },
          story: { fa: "", en: "" },
          change_context: { fa: "", en: "" },
          evidence: [],
          fix_steps: [],
          bugcheck_hex: null,
          bugcheck_name: null,
          suspect_module: null,
          raw_events: [],
          dump: null,
          flight_samples: []
        }
      });
    }

    // 8. Flagged drivers (direct PnP re-scan + DISM check!)
    const errDrv = snapshot.drivers.filter((d) => d.has_error || d.linked_incident_ids.length > 0);
    if (errDrv.length > 0) {
      list.push({
        id: "warn-drv",
        severity: "warning",
        domain: lang === "fa" ? "درایور" : "Driver",
        title: lang === "fa" ? `${errDrv.length} درایور خطادار یا مرتبط با کرش` : `${errDrv.length} Driver(s) Flagged`,
        oneLine:
          lang === "fa"
            ? `درایور ${errDrv[0].module_name || errDrv[0].display_name} خطا دارد؛ اسکن مجدد PnP و بررسی سلامت اجرا می‌شود.`
            : `${errDrv[0].module_name || errDrv[0].display_name} reported an error — re-scan PnP & health.`,
        targetPage: "drivers",
        incident: {
          id: "synth-drv-scan",
          ts_epoch_ms: Date.now(),
          severity: "warning",
          category: "driver",
          confidence: 85,
          split: [{ category: "driver", pct: 85 }],
          occurrence_30d: 1,
          rule_id: "WIN-DRV-RESCAN",
          title: { fa: `بررسی و اسکن مجدد درایور ${errDrv[0].module_name || errDrv[0].display_name}`, en: `Re-scan Driver ${errDrv[0].module_name || errDrv[0].display_name}` },
          short_reason: { fa: "درایور خطادار شناسایی شد.", en: "Flagged driver detected." },
          story: { fa: "", en: "" },
          change_context: { fa: "", en: "" },
          evidence: [],
          fix_steps: [],
          bugcheck_hex: null,
          bugcheck_name: null,
          suspect_module: errDrv[0].module_name || null,
          raw_events: [],
          dump: null,
          flight_samples: []
        }
      });
    }
    return list;
  }, [snapshot, settings, netReport, diskReport, liveFrame, activeIncidents, windowWerCount, windowLkeCount, windowNetCount, windowLabel, lang]);

  const handleFixIncident = async (inc: Incident) => {
    if (fixingId) return;
    setFixingId(inc.id);
    setAssistantIncident(null);
    try {
      const report = await fixIncident(inc);
      setActiveReport(report);
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
      if (report.success) {
        setResolvedMarkers((prev) => [
          { target_key: report.target_key, fixed_at_ms: report.fixed_at_ms, label: inc.title.en },
          ...prev.filter((m) => m.target_key !== report.target_key)
        ]);
        showToast(lang === "fa" ? "رفع اشکال انجام شد و گزارش آماده است." : "Fix finished — report ready.");
      } else if (report.needs_admin) {
        showToast(
          lang === "fa"
            ? "برای تکمیل این ترمیم نیاز به دسترسی ادمین است."
            : "Administrator access is required to complete this repair."
        );
      } else {
        showToast(
          lang === "fa"
            ? "تعمیر کامل انجام نشد — جزئیات را در گزارش ببینید."
            : "Repair did not succeed — check report details."
        );
      }
    } catch (err) {
      showToast(lang === "fa" ? `خطا در رفع مشکل: ${err}` : `Fix failed: ${err}`);
    } finally {
      setFixingId(null);
    }
  };

  const handleRunToolbox = async (actionId: string) => {
    if (toolboxBusy) return;
    setToolboxBusy(actionId);
    try {
      const report = await runToolboxAction(actionId);
      setActiveReport(report);
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
    } catch (err) {
      showToast(String(err));
    } finally {
      setToolboxBusy(null);
    }
  };

  const handleScanLargeFiles = async () => {
    if (largeScanning) return;
    setLargeScanning(true);
    try {
      const list = await findLargeFiles(300);
      setLargeFiles(list);
    } catch (err) {
      showToast(String(err));
    } finally {
      setLargeScanning(false);
    }
  };

  const handleRevealFile = async (path: string) => {
    try {
      await revealInExplorer(path);
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleScanRam = async () => {
    if (ramScanLoading) return;
    setRamScanLoading(true);
    try {
      const rep = await scanRamRelief();
      setRamReport(rep);
    } catch (err) {
      showToast(String(err));
    } finally {
      setRamScanLoading(false);
    }
  };

  const handleScanDiskCleanup = async () => {
    if (cleanupScanLoading) return;
    setCleanupScanLoading(true);
    try {
      const rep = await scanDiskCleanup();
      setCleanupReport(rep);
      if (rep.large_files.length) setLargeFiles(rep.large_files);
    } catch (err) {
      showToast(String(err));
    } finally {
      setCleanupScanLoading(false);
    }
  };

  const openSpaceRam = (tab: "ram" | "disk") => {
    setSpaceRamTab(tab);
    if (tab === "ram") handleScanRam();
    else handleScanDiskCleanup();
  };

  const handleCloseSelectedApps = async (pids: number[]) => {
    if (spaceRamBusy || pids.length === 0) return;
    setSpaceRamBusy(true);
    try {
      const report = await closeSelectedApps(pids);
      setSpaceRamTab(null);
      setActiveReport(report);
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
      handleScanRam();
    } catch (err) {
      showToast(String(err));
    } finally {
      setSpaceRamBusy(false);
    }
  };

  const handleRunDiskCleanup = async (ids: string[]) => {
    if (spaceRamBusy || ids.length === 0) return;
    setSpaceRamBusy(true);
    try {
      const report = await runDiskCleanup(ids);
      setSpaceRamTab(null);
      setActiveReport(report);
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
      handleFetchDiskHealth();
      handleScanDiskCleanup();
    } catch (err) {
      showToast(String(err));
    } finally {
      setSpaceRamBusy(false);
    }
  };

  const handleRecycleFile = async (path: string) => {
    if (recyclingPath) return;
    setRecyclingPath(path);
    try {
      await recycleUserFile(path);
      setCleanupReport((prev) =>
        prev ? { ...prev, large_files: prev.large_files.filter((f) => f.path !== path) } : prev
      );
      setLargeFiles((prev) => prev.filter((f) => f.path !== path));
      showToast(
        lang === "fa"
          ? "فایل به سطل زباله منتقل شد (قابل بازیابی)."
          : "File moved to Recycle Bin (recoverable)."
      );
      handleFetchDiskHealth();
    } catch (err) {
      showToast(String(err));
    } finally {
      setRecyclingPath(null);
    }
  };

  const handleOpenTaskMgr = async () => {
    try {
      await openTaskManager();
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleRunTracert = async (target: string) => {
    if (tracertRunning) return;
    setTracertRunning(true);
    try {
      const rep = await runQuickTracert(target);
      setTracert(rep);
    } catch (err) {
      showToast(String(err));
    } finally {
      setTracertRunning(false);
    }
  };

  const handleRunDnsBenchmark = async () => {
    if (dnsBenchmarking) return;
    setDnsBenchmarking(true);
    try {
      const rep = await runDnsBenchmark();
      setDnsBenchmark(rep);
      if (rep.fastest_id) {
        const hit = rep.items.find((i) => i.profile.id === rep.fastest_id);
        if (hit && hit.latency_ms !== null) {
          showToast(
            lang === "fa"
              ? `سریع‌ترین DNS: ${hit.profile.name.fa} (${hit.latency_ms}ms)`
              : `Fastest DNS: ${hit.profile.name.en} (${hit.latency_ms}ms)`
          );
        }
      }
    } catch (err) {
      showToast(String(err));
    } finally {
      setDnsBenchmarking(false);
    }
  };

  const handleRunMtuDiscovery = async () => {
    if (mtuRunning) return;
    setMtuRunning(true);
    try {
      const rep = await runMtuDiscovery();
      setMtuReport(rep);
    } catch (err) {
      showToast(String(err));
    } finally {
      setMtuRunning(false);
    }
  };

  const handleVerifyIncidentState = async (inc: Incident): Promise<{ ok: boolean; message: string }> => {
    try {
      if (inc.category === "network") {
        const net = await runNetworkProbe();
        setNetReport(net);
        const ok = net.internet_open && !net.findings.some((f) => f.level === "error");
        return {
          ok,
          message: ok
            ? lang === "fa"
              ? "بررسی زنده تأیید کرد: اینترنت و شبکه الان سالم هستند!"
              : "Live check confirmed: network & internet look healthy now!"
            : lang === "fa"
            ? `بررسی زنده هنوز خطایی پیدا کرد: ${net.headline.fa}`
            : `Live check still detected an issue: ${net.headline.en}`
        };
      }
      if (inc.rule_id.includes("DISK") || inc.rule_id.includes("TEMP")) {
        const d = await fetchDiskHealth();
        setDiskReport(d);
        const bad = d.drives.some((x) => x.verdict === "bad") || d.partitions.some((p) => p.used_pct >= 93);
        return {
          ok: !bad,
          message: !bad
            ? lang === "fa" ? "وضعیت زنده دیسک‌ها و فضای درایوها در محدوده امن است." : "Live disk & space check looks healthy."
            : lang === "fa" ? "هنوز هشدار دیسک یا کمبود فضای جدی دیده می‌شود." : "Disk warning or low space still detected."
        };
      }
      const fast = await triggerFastScan(windowHours);
      setSnapshot(fast);
      const stillHung = (fast.top_processes ?? []).some((p) => p.is_hung);
      return {
        ok: !stillHung,
        message: !stillHung
          ? lang === "fa" ? "بررسی زنده: هیچ برنامه هنگ‌کرده‌ای الان فعال نیست." : "Live check: no hung processes currently active."
          : lang === "fa" ? "برنامه هنگ‌کرده هنوز در سیستم باز است." : "A hung process is still running."
      };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  };

  const handleOpenRepairAssistant = (inc: Incident) => {
    setAssistantIncident(inc);
  };

  const handleCompleteGuided = async (
    stepsDone: string[],
    note: string,
    resolved: boolean,
    usedLearned: boolean
  ) => {
    if (!assistantIncident) return;
    const inc = assistantIncident;
    const key = targetKeyForIncident(inc);
    try {
      const report = await recordGuidedResolution({
        targetKey: key,
        incidentId: inc.id,
        titleFa: inc.title.fa,
        titleEn: inc.title.en,
        problemFa: inc.short_reason.fa,
        problemEn: inc.short_reason.en,
        stepsDone,
        note,
        resolved,
        usedLearned
      });
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
      if (resolved) {
        setAssistantIncident(null);
        setActiveReport(report);
        setResolvedMarkers((prev) => [
          { target_key: key, fixed_at_ms: report.fixed_at_ms, label: inc.title.en },
          ...prev.filter((m) => m.target_key !== key)
        ]);
        if (usedLearned) {
          setLearnedSolutions((prev) =>
            prev.map((s) => (s.target_key === key ? { ...s, times_used: s.times_used + 1 } : s))
          );
        }
        showToast(lang === "fa" ? "گزارش حل مرحله‌به‌مرحله ثبت شد." : "Guided resolution saved.");
      } else {
        showToast(lang === "fa" ? "ثبت شد — می‌توانید راه‌حل شخصی‌تان را بنویسید." : "Noted — you can teach CrashLens your fix.");
      }
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleSaveLearned = async (sol: LearnedSolution, markResolved: boolean) => {
    if (!assistantIncident) return;
    const inc = assistantIncident;
    try {
      const report = await saveLearnedSolution(sol, inc.id, markResolved);
      setLearnedSolutions((prev) => [sol, ...prev.filter((s) => s.target_key !== sol.target_key)]);
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
      if (markResolved) {
        setResolvedMarkers((prev) => [
          { target_key: sol.target_key, fixed_at_ms: report.fixed_at_ms, label: sol.problem_title },
          ...prev.filter((m) => m.target_key !== sol.target_key)
        ]);
      }
      setAssistantIncident(null);
      setActiveReport(report);
      showToast(lang === "fa" ? "ممنون! راه‌حل جدید یادگرفته شد." : "Learned & saved locally!");
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleDeleteLearned = async (targetKey: string) => {
    try {
      await deleteLearnedSolution(targetKey);
      setLearnedSolutions((prev) => prev.filter((s) => s.target_key !== targetKey));
      showToast(lang === "fa" ? "راه‌حل ذخیره‌شده حذف شد." : "Learned solution removed.");
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleCloseHung = async (pid: number, name: string) => {
    try {
      const report = await closeHungApp(pid, name);
      setActiveReport(report);
      setFixReports((prev) => [report, ...prev]);
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleRequestAdmin = async () => {
    try {
      await requestAdminRestart();
    } catch (err) {
      showToast(
        lang === "fa"
          ? `درخواست دسترسی ادمین تایید نشد (${err})`
          : `Admin elevation canceled (${err})`
      );
    }
  };

  const handleScan = async (hours = windowHours) => {
    if (scanning) return;
    setScanning(true);
    try {
      const next = await triggerScan(hours);
      setSnapshot(next);
      setLiveEvents(next.live_events ?? []);
      if (next.resolved_markers) setResolvedMarkers(next.resolved_markers);
      if (next.fix_reports) setFixReports(next.fix_reports);
      if (next.learned_solutions) setLearnedSolutions(next.learned_solutions);
      showToast(lang === "fa" ? "اسکن کامل تمام حوزه‌ها انجام شد." : "Full diagnostic scan completed.");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(lang === "fa" ? `خطا در اسکن: ${msg}` : `Scan failed: ${msg}`);
    } finally {
      setScanning(false);
    }
  };

  const handleRefreshLiveEvents = async () => {
    setRefreshingEvents(true);
    try {
      const rows = await fetchLiveEvents(false);
      setLiveEvents(rows);
      setNewEventsCount(0);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    } finally {
      setRefreshingEvents(false);
    }
  };

  const handleFetchDiskHealth = async () => {
    if (diskScanning) return;
    setDiskScanning(true);
    setDiskError("");
    try {
      const rep = await fetchDiskHealth();
      setDiskReport(rep);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setDiskError(msg);
      showToast(msg);
    } finally {
      setDiskScanning(false);
    }
  };

  const handleReadFullSmart = async () => {
    if (smartLoading) return;
    setSmartLoading(true);
    try {
      const rep = await readFullSmart();
      setDiskReport(rep);
      const got = rep.drives.some((d) => d.health_pct !== null || d.temp_c !== null);
      showToast(
        got
          ? lang === "fa"
            ? "اطلاعات کامل SMART دیسک‌ها خوانده و ذخیره شد."
            : "Full SMART disk health read and cached."
          : lang === "fa"
          ? "دسترسی ادمین (Allow) لغو شد یا SMART در دسترس نبود."
          : "Admin Allow canceled or SMART unavailable."
      );
    } catch (err) {
      showToast(String(err));
    } finally {
      setSmartLoading(false);
    }
  };

  const handleRunDiskScan = async (driveModel: string) => {
    await handleFixIncident({
      id: `disk-scan-${Date.now()}`,
      ts_epoch_ms: Date.now(),
      severity: "warning",
      category: "hardware",
      confidence: 95,
      split: [{ category: "hardware", pct: 95 }],
      occurrence_30d: 1,
      rule_id: "WIN-DISK-0154",
      title: { fa: `اسکن آنلاین دیسک (${driveModel})`, en: `Online Disk Scan (${driveModel})` },
      short_reason: { fa: "بررسی سلامت فایل‌سیستم NTFS روی درایو ویندوز.", en: "Verify NTFS file system health on C:." },
      story: { fa: "", en: "" },
      change_context: { fa: "", en: "" },
      evidence: [],
      fix_steps: [],
      bugcheck_hex: null,
      bugcheck_name: null,
      suspect_module: null,
      raw_events: [],
      dump: null,
      flight_samples: []
    });
  };

  const handleCleanTempFiles = async () => {
    await handleFixIncident({
      id: `temp-clean-${Date.now()}`,
      ts_epoch_ms: Date.now(),
      severity: "info",
      category: "software",
      confidence: 95,
      split: [{ category: "software", pct: 95 }],
      occurrence_30d: 1,
      rule_id: "WIN-TEMP-CLEAN",
      title: { fa: "پاک‌سازی فایل‌های موقت ایمن (TEMP & DXCache)", en: "Clean Safe Temp Files (TEMP & DXCache)" },
      short_reason: { fa: "آزادسازی فضای درایو بدون دست زدن به فایل‌های شخصی.", en: "Free disk space without touching personal files." },
      story: { fa: "", en: "" },
      change_context: { fa: "", en: "" },
      evidence: [],
      fix_steps: [],
      bugcheck_hex: null,
      bugcheck_name: null,
      suspect_module: null,
      raw_events: [],
      dump: null,
      flight_samples: []
    });
    handleFetchDiskHealth();
  };

  const handleRunReachability = async () => {
    if (reachScanning) return;
    setReachScanning(true);
    try {
      const r = await runReachabilityCheck();
      setReachability(r);
    } catch (err) {
      showToast(String(err));
    } finally {
      setReachScanning(false);
    }
  };

  const handleRunNetProbe = async () => {
    if (netScanning) return;
    setNetScanning(true);
    try {
      const r = await runNetworkProbe();
      setNetReport(r);
      setInternetPulse({
        checked_at_ms: r.checked_at_ms,
        online: r.internet_open,
        status: r.overall,
        latency_ms: r.latency_ms,
        label: r.internet_open
          ? {
              fa: r.latency_ms ? `آنلاین • ${r.latency_ms}ms` : "آنلاین",
              en: r.latency_ms ? `Online • ${r.latency_ms}ms` : "Online"
            }
          : { fa: "محدود / قطع", en: "Limited / Offline" }
      });
    } catch (err) {
      showToast(String(err));
    } finally {
      setNetScanning(false);
    }
  };

  const handleNetFix = async (fixId: string) => {
    if (netFixingKey) return;
    setNetFixingKey(fixId);
    try {
      const report = await applyNetworkFix(fixId);
      setActiveReport(report);
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
      // Always re-probe after attempting a fix so UI immediately reflects real state.
      handleRunNetProbe();
    } catch (err) {
      showToast(String(err));
    } finally {
      setNetFixingKey(null);
    }
  };

  const handleFixAllNet = async () => {
    if (netFixingKey || !netReport) return;
    const fixIds = Array.from(
      new Set(
        netReport.findings
          .filter((f) => (f.level === "error" || f.level === "warning") && f.fix_id)
          .map((f) => f.fix_id as string)
      )
    );
    if (fixIds.length === 0) return;
    setNetFixingKey("all");
    try {
      const batchReport = await applyNetworkFixBatch(fixIds);
      setActiveReport(batchReport);
      setFixReports((prev) => [batchReport, ...prev.filter((r) => r.id !== batchReport.id)]);
      handleRunNetProbe();
    } catch (err) {
      showToast(String(err));
    } finally {
      setNetFixingKey(null);
    }
  };

  const handleUnresolveAll = async () => {
    try {
      await unresolveIssue();
      setResolvedMarkers([]);
      setShowResolvedTab(false);
      showToast(lang === "fa" ? "موارد آرشیوشده به لیست فعال بازگردانده شدند." : "Archived issues restored to active list.");
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleNetUndo = async () => {
    if (netFixingKey) return;
    setNetFixingKey("undo");
    try {
      const report = await undoNetworkFix();
      setActiveReport(report);
      setFixReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
      handleRunNetProbe();
    } catch (err) {
      showToast(String(err));
    } finally {
      setNetFixingKey(null);
    }
  };

  const handleToggleMini = async () => {
    try {
      await toggleMiniMonitor();
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleCheckUpdate = async () => {
    if (updateChecking) return;
    setUpdateChecking(true);
    try {
      const res = await checkForUpdate();
      setUpdateResult(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setUpdateResult({
        current_version: "1.7.0",
        latest_version: null,
        update_available: false,
        status: "error",
        release_name: null,
        published_at: null,
        notes: "",
        release_url: "https://github.com/Abbasbarat/CrashLens/releases",
        setup_asset_name: null,
        setup_asset_size_bytes: null,
        checked_at_ms: Date.now(),
        message: {
          fa: `بررسی آپدیت ناموفق بود: ${msg}`,
          en: `Update check failed: ${msg}`
        }
      });
    } finally {
      setUpdateChecking(false);
    }
  };

  const handleOpenUpdateUrl = async (url: string) => {
    try {
      await openUpdateUrl(url);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    }
  };

  const openIncident = (id: string) => {
    setShowResolvedTab(false);
    setSelectedId(id);
    setMobileDetail(true);
    setPage("incidents");
  };

  const openNetworkTab = () => {
    setPage("network");
    if (!netReport && !netScanning) {
      handleRunNetProbe();
    }
    if (!reachability && !reachScanning) {
      handleRunReachability();
    }
  };

  const diskAlertCount =
    (diskReport?.drives.filter((d) => d.verdict === "bad" || d.verdict === "caution").length ?? 0) +
    (diskReport?.partitions.filter((p) => p.used_pct >= 88).length ?? 0);

  const navItems: Array<{ id: Page; label: string; icon: ReactNode; badge?: number }> = [
    { id: "home", label: tr.nav.home, icon: <IconHome /> },
    { id: "live", label: tr.nav.live, icon: <IconPulse />, badge: newEventsCount > 0 ? newEventsCount : undefined },
    { id: "incidents", label: tr.nav.incidents, icon: <IconTimeline />, badge: activeIncidents.filter((i) => i.severity === "critical").length || undefined },
    { id: "disks", label: lang === "fa" ? "سلامت دیسک‌ها" : "Disk Health", icon: <IconDisk />, badge: diskAlertCount || undefined },
    { id: "hardware", label: tr.nav.hardware, icon: <IconCpu /> },
    { id: "drivers", label: tr.nav.drivers, icon: <IconDriver /> },
    {
      id: "network",
      label: lang === "fa" ? "اینترنت و شبکه" : "Internet & Network",
      icon: <IconNetwork />,
      badge: netReport ? netReport.findings.filter((f) => f.level === "error").length || undefined : undefined
    },
    { id: "perf", label: lang === "fa" ? "عملکرد و بوت" : "Perf & Boot", icon: <IconPulse /> },
    { id: "settings", label: tr.nav.settings, icon: <IconSettings /> }
  ];

  // Fallback empty shell so the live 1s Pulse & Logs render IMMEDIATELY on frame 1 (never stuck on Skeleton!).
  const snap: DiagnosticSnapshot = snapshot ?? {
    generated_at_ms: Date.now(),
    system: {
      os_name: "Windows",
      os_version: "",
      os_build: "",
      hostname: "",
      username: "",
      cpu_model: "",
      total_ram_gb: liveFrame?.ram_total_gb ?? 0,
      gpu_model: "",
      local_ip: null,
      last_boot_ms: 0,
      uptime_sec: liveFrame?.uptime_sec ?? 0
    },
    health: {
      overall: 100,
      stability: 100,
      hardware: 100,
      drivers: 100,
      performance: 100,
      network: 100,
      status: { fa: "در حال اسکن سریع...", en: "Running quick scan..." },
      computed_at_ms: Date.now()
    },
    incidents: [],
    sensors: [],
    disks: [],
    drivers: [],
    updates: [],
    boot_phases: [],
    startup_apps: [],
    network_events: [],
    recent_telemetry: [],
    live_events: liveEvents,
    top_processes: liveFrame?.top_processes ?? [],
    whea_count_30d: 0,
    kernel_power_41_30d: 0,
    wer_reports_30d: 0,
    live_kernel_events_30d: 0,
    ram_diag_status: { fa: "در حال بررسی...", en: "Checking..." },
    db_size_bytes: 0,
    service_running: false,
    burst_events_24h: 0,
    burst_seconds_24h: 0,
    collector_warnings: []
  };

  const driverStats = useMemo(() => {
    const list = snapshot?.drivers ?? [];
    let running = 0;
    let missing = 0;
    let stopped = 0;
    let signed_ok = 0;
    let unsigned = 0;
    let error = 0;
    let unknown = 0;
    for (const d of list) {
      const st = d.state ?? "unknown";
      const isMissing = Boolean(d.is_missing_driver || d.status_code === 28 || st === "missing");
      const sigKnown = Boolean(d.signature_known);
      if (isMissing) missing++;
      else if (st === "running") running++;
      else if (st === "stopped") stopped++;
      if (sigKnown && d.is_signed && !d.has_error && !isMissing && d.linked_incident_ids.length === 0) {
        signed_ok++;
      }
      if (sigKnown && !d.is_signed && !isMissing) unsigned++;
      if ((d.has_error && !isMissing && d.status_code !== 28) || d.linked_incident_ids.length > 0) error++;
      if (!isMissing && (!sigKnown || st === "unknown")) unknown++;
    }
    return { all: list.length, running, missing, stopped, signed_ok, unsigned, error, unknown };
  }, [snapshot]);

  const filteredDrivers = useMemo(() => {
    const list = snapshot?.drivers ?? [];
    const q = driverQuery.trim().toLowerCase();
    return list.filter((d) => {
      const st = d.state ?? "unknown";
      const isMissing = Boolean(d.is_missing_driver || d.status_code === 28 || st === "missing");
      const sigKnown = Boolean(d.signature_known);
      if (driverFilter === "running" && !(st === "running" && !isMissing)) return false;
      if (driverFilter === "missing" && !isMissing) return false;
      if (driverFilter === "stopped" && !(st === "stopped" && !isMissing)) return false;
      if (
        driverFilter === "signed_ok" &&
        !(sigKnown && d.is_signed && !d.has_error && !isMissing && d.linked_incident_ids.length === 0)
      ) {
        return false;
      }
      if (driverFilter === "unsigned" && !(sigKnown && !d.is_signed && !isMissing)) return false;
      if (
        driverFilter === "error" &&
        !((d.has_error && !isMissing && d.status_code !== 28) || d.linked_incident_ids.length > 0)
      ) {
        return false;
      }
      if (driverFilter === "unknown" && !(!isMissing && (!sigKnown || st === "unknown"))) return false;
      if (!q) return true;
      return (
        d.display_name.toLowerCase().includes(q) ||
        d.module_name.toLowerCase().includes(q) ||
        d.provider.toLowerCase().includes(q)
      );
    });
  }, [snapshot, driverFilter, driverQuery]);

  // Only treat active critical incidents / live hung processes / bad disk / offline internet as current problems on Home!
  // Minor past warnings (like a brief earlier Chrome/Word hang) remain safely inside Incidents without alarming the user.
  const latest = activeIncidents.find((i) => i.severity === "critical") ?? null;
  const criticalWarningCount = earlyWarnings.filter((w) => w.severity === "critical").length;
  const pastMinorCount = activeIncidents.filter((i) => i.severity === "warning").length;
  const selected = filteredIncidents.find((i) => i.id === selectedId) ?? filteredIncidents[0];
  const tauriLive = isTauriRuntime();
  const dbMb = (snap.db_size_bytes / (1024 * 1024)).toFixed(1);
  const procs = liveFrame?.top_processes ?? snap.top_processes ?? [];
  const cpuVal = liveFrame?.sample.cpu_pct ?? 0;
  const ramVal = liveFrame?.sample.ram_pct ?? 0;
  const diskVal = liveFrame?.disk_active_pct ?? 0;
  const gpuTemp = liveFrame?.sample.gpu_temp_c ?? snap.sensors.find((s) => s.id === "gpu-temp-nvml")?.value ?? null;
  const gpuLoad = liveFrame?.sample.gpu_load_pct ?? null;
  const maxDiskPct = Math.max(0, ...(diskReport?.partitions.map((p) => p.used_pct) ?? []));

  return (
    <div className="cl-app">
      {!tauriLive && (
        <div className="cl-demo-ribbon">
          <span>{tr.previewBanner}</span>
          <span>CrashLens v1.7.0 • Audited Release</span>
        </div>
      )}

      {loadError && (
        <div style={{ padding: "8px 18px", background: "var(--cl-crit-dim)", borderBottom: "1px solid var(--cl-crit)", display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, fontSize: 12 }}>
          <span style={{ color: "var(--cl-crit)" }}>
            {lang === "fa" ? `خطا در خواندن بخشی از اطلاعات: ${loadError}` : `Scan error: ${loadError}`}
          </span>
          <button className="cl-btn cl-btn-ghost" onClick={() => runInitialPipeline(windowHours)}>
            {lang === "fa" ? "تلاش مجدد" : "Retry"}
          </button>
        </div>
      )}

      {/* Top Bar */}
      <header className="cl-topbar">
        <div className="cl-brand">
          <LogoIcon />
          <div>
            <div className="cl-brand-name">CrashLens</div>
          </div>
          <span className="cl-pill cl-pill-ok">
            <span className="cl-dot-pulse" />
            <span>{lang === "fa" ? "زنده • ۱ث" : "LIVE • 1s"}</span>
          </span>
          <button
            className={
              (!internetPulse
                ? "cl-pill cl-pill-info"
                : internetPulse.status === "ok"
                ? "cl-pill cl-pill-ok"
                : internetPulse.status === "warning"
                ? "cl-pill cl-pill-warn"
                : "cl-pill cl-pill-crit") + " cl-pill-btn"
            }
            onClick={openNetworkTab}
            title={lang === "fa" ? "باز کردن دکتر اینترنت و شبکه" : "Open Internet & Network Doctor"}
          >
            <span>{internetPulse ? pick(internetPulse.label, lang) : lang === "fa" ? "تست اینترنت..." : "Net..."}</span>
          </button>
          <span className={snap.service_running ? "cl-pill cl-pill-teal" : "cl-pill cl-pill-warn"}>
            <span>{snap.service_running ? tr.serviceActive : tr.serviceStopped}</span>
          </span>
          {snap.is_admin ? (
            <span className="cl-pill cl-pill-ok">
              <span>{lang === "fa" ? "ادمین فعال" : "Admin Active"}</span>
            </span>
          ) : (
            <button
              className="cl-pill cl-pill-warn cl-pill-btn"
              onClick={handleRequestAdmin}
              title={lang === "fa" ? "برای ترمیم‌های عمیق ویندوز، دسترسی ادمین بدهید" : "Grant Administrator privileges for deep repairs"}
            >
              <span>{lang === "fa" ? "فعال‌سازی دسترسی ادمین" : "Enable Admin"}</span>
            </button>
          )}
          {deepScanning && (
            <span className="cl-pill cl-pill-info">
              <span className="cl-spin"><IconScan /></span>
              <span>{lang === "fa" ? "تکمیل اسکن عمیق..." : "Deep scan..."}</span>
            </span>
          )}
        </div>

        <div className="cl-controls">
          <div className="cl-seg" title={lang === "fa" ? "بازه زمانی نمایش خطاها و لاگ‌ها" : "Time window for issues & events"}>
            {([
              [24, lang === "fa" ? "۲۴ ساعت" : "24h"],
              [168, lang === "fa" ? "۷ روز" : "7d"],
              [720, lang === "fa" ? "۳۰ روز" : "30d"]
            ] as const).map(([h, label]) => (
              <button
                key={h}
                className={windowHours === h ? "active" : ""}
                onClick={() => setWindowHours(h)}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="cl-seg">
            <button className={mode === "simple" ? "active" : ""} onClick={() => setMode("simple")}>
              {tr.simple}
            </button>
            <button className={mode === "expert" ? "active" : ""} onClick={() => setMode("expert")}>
              {tr.expert}
            </button>
          </div>
          <div className="cl-seg">
            <button
              className={lang === "fa" ? "active" : ""}
              onClick={() => updateSettings({ ...settings, language: "fa" })}
            >
              فا
            </button>
            <button
              className={lang === "en" ? "active" : ""}
              onClick={() => updateSettings({ ...settings, language: "en" })}
            >
              EN
            </button>
          </div>
          <button
            className="cl-btn cl-btn-ghost"
            title={lang === "fa" ? "نمایش یا مخفی کردن ویجت شناور همیشه-رو" : "Toggle Floating HUD"}
            onClick={handleToggleMini}
          >
            <span>{lang === "fa" ? "ویجت شناور" : "Floating HUD"}</span>
          </button>
          <button
            className="cl-btn cl-btn-ghost"
            aria-label={lang === "fa" ? "تغییر تم روشن یا تاریک" : "Toggle light or dark theme"}
            title={lang === "fa" ? "تغییر تم" : "Theme"}
            onClick={() => updateSettings({ ...settings, theme: settings.theme === "dark" ? "light" : "dark" })}
          >
            {settings.theme === "dark" ? <IconSun /> : <IconMoon />}
          </button>
          <button className="cl-btn cl-btn-primary" onClick={() => handleScan(windowHours)} disabled={scanning}>
            <span className={scanning ? "cl-spin" : ""}><IconScan /></span>
            <span>{scanning ? tr.scanning : tr.scanNow}</span>
          </button>
        </div>
      </header>

      <div className="cl-body">
        <nav className="cl-sidebar">
          {navItems.map((n) => (
            <button
              key={n.id}
              className={`cl-nav-btn ${page === n.id ? "active" : ""}`}
              onClick={() => {
                setPage(n.id);
                if (n.id === "live") setNewEventsCount(0);
                if (n.id === "network") {
                  if (!netReport && !netScanning) handleRunNetProbe();
                  if (!reachability && !reachScanning) handleRunReachability();
                }
                if (n.id === "disks" && !diskReport && !diskScanning) handleFetchDiskHealth();
              }}
            >
              {n.icon}
              <span>{n.label}</span>
              {n.badge !== undefined && <span className="cl-nav-badge cl-tabular">{n.badge}</span>}
            </button>
          ))}
          <div className="cl-sidebar-foot">
            <div>
              {tr.lastScan} <strong>{formatTime(snap.generated_at_ms, lang)}</strong>
            </div>
            <div className="cl-mono">SQLite: {dbMb} / {settings.retention.max_mb} MB</div>
            <div className="cl-mono cl-soft">CrashLens v1.7.0</div>
          </div>
        </nav>

        <main className="cl-main">
          {page === "home" && (
            <>
              {/* Live System Pulse Strip (Task Manager style, ticks every 1s!) */}
              <div className="cl-pulse-grid">
                <div className="cl-pulse-card">
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                    <span className="cl-muted">CPU</span>
                    <span className="cl-soft cl-tabular">{liveFrame ? formatUptime(liveFrame.uptime_sec, lang) : ""}</span>
                  </div>
                  <div className="cl-pulse-val" style={{ color: cpuVal >= 90 ? "var(--cl-crit)" : "var(--cl-primary)" }}>
                    {cpuVal.toFixed(0)}%
                  </div>
                  <Sparkline values={cpuHist} color="var(--cl-primary)" />
                </div>

                <div className="cl-pulse-card">
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                    <span className="cl-muted">RAM</span>
                    <span className="cl-soft cl-tabular">
                      {liveFrame ? `${liveFrame.ram_used_gb} / ${liveFrame.ram_total_gb} GB` : `${snap.system.total_ram_gb} GB`}
                    </span>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 8 }}>
                    <div className="cl-pulse-val" style={{ color: ramVal >= 95 ? "var(--cl-crit)" : ramVal >= 88 ? "var(--cl-warn)" : "var(--cl-info)" }}>
                      {ramVal.toFixed(0)}%
                    </div>
                    <button
                      className="cl-link-btn cl-small"
                      style={{ color: ramVal >= 95 ? "var(--cl-crit)" : ramVal >= 88 ? "var(--cl-warn)" : undefined }}
                      onClick={() => openSpaceRam("ram")}
                    >
                      {lang === "fa" ? "آزادسازی رم" : "Free RAM"}
                    </button>
                  </div>
                  <Sparkline values={ramHist} color="var(--cl-info)" />
                </div>

                <div className="cl-pulse-card">
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                    <span className="cl-muted">{lang === "fa" ? "فعالیت دیسک" : "Disk Active"}</span>
                    <span className="cl-soft cl-mono">
                      ↓{formatRate(liveFrame?.net_rx_kbps ?? 0)}
                    </span>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 8 }}>
                    <div className="cl-pulse-val" style={{ color: diskVal >= 90 || maxDiskPct >= 95 ? "var(--cl-crit)" : maxDiskPct >= 88 ? "var(--cl-warn)" : "var(--cl-ok)" }}>
                      {diskVal.toFixed(0)}%
                    </div>
                    <button
                      className="cl-link-btn cl-small"
                      style={{ color: maxDiskPct >= 95 ? "var(--cl-crit)" : maxDiskPct >= 88 ? "var(--cl-warn)" : undefined }}
                      onClick={() => openSpaceRam("disk")}
                    >
                      {lang === "fa" ? "آزادسازی فضا" : "Free Space"}
                    </button>
                  </div>
                  <Sparkline values={diskHist} color="var(--cl-ok)" />
                </div>

                <div className="cl-pulse-card">
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                    <span className="cl-muted">{lang === "fa" ? "دمای GPU (NVML)" : "GPU Temp (NVML)"}</span>
                    <span className="cl-soft cl-tabular">
                      {gpuLoad !== null ? `${gpuLoad.toFixed(0)}% load` : "↑" + formatRate(liveFrame?.net_tx_kbps ?? 0)}
                    </span>
                  </div>
                  <div className="cl-pulse-val" style={{ color: (gpuTemp ?? 0) >= 82 ? "var(--cl-crit)" : "var(--cl-warn)" }}>
                    {gpuTemp !== null ? `${gpuTemp.toFixed(0)}°C` : "—"}
                  </div>
                  <Sparkline values={gpuTempHist} color="var(--cl-warn)" max={100} />
                </div>
              </div>

              {/* Compact IP / Location + Iran/Global Reachability Strip (FilterCheck-inspired) */}
              {reachability && (
                <div
                  className="cl-card-sub"
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    padding: "10px 14px"
                  }}
                >
                  <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, fontSize: 12.5 }}>
                    <span className="cl-small cl-muted">{lang === "fa" ? "IP و موقعیت:" : "IP & Location:"}</span>
                    <strong className="cl-mono">
                      {reachability.identity.success
                        ? hideHomeIp
                          ? `${reachability.identity.ip.split(".")[0] ?? "••"}.•••.•••.${reachability.identity.ip.split(".").slice(-1)[0] ?? "••"}`
                          : reachability.identity.ip
                        : lang === "fa" ? "آفلاین" : "Offline"}
                    </strong>
                    {reachability.identity.success && (
                      <>
                        <span className="cl-small cl-soft">
                          {[reachability.identity.city, reachability.identity.country].filter(Boolean).join(", ") ||
                            reachability.identity.country_code}
                        </span>
                        <button className="cl-link-btn cl-small" onClick={() => setHideHomeIp((v) => !v)}>
                          {hideHomeIp ? (lang === "fa" ? "نمایش" : "Show") : (lang === "fa" ? "مخفی" : "Hide")}
                        </button>
                      </>
                    )}
                    <span className={reachability.iran_online > 0 ? "cl-pill cl-pill-ok cl-tabular" : "cl-pill cl-pill-crit cl-tabular"}>
                      {lang === "fa"
                        ? `داخلی: ${reachability.iran_online}/${reachability.iran_total}`
                        : `IR: ${reachability.iran_online}/${reachability.iran_total}`}
                    </span>
                    <span className={reachability.global_online > 0 ? "cl-pill cl-pill-ok cl-tabular" : "cl-pill cl-pill-crit cl-tabular"}>
                      {lang === "fa"
                        ? `خارجی: ${reachability.global_online}/${reachability.global_total}`
                        : `Global: ${reachability.global_online}/${reachability.global_total}`}
                    </span>
                  </div>
                  <button className="cl-link-btn cl-small" onClick={openNetworkTab}>
                    {lang === "fa" ? "مشاهده پینگ سایت‌ها ←" : "Site Pings →"}
                  </button>
                </div>
              )}

              {/* Unified All-Domain Issue List: Click row -> 1 ultra-simple line + direct Fix button! */}
              {earlyWarnings.length > 0 && (
                <div className="cl-card" style={{ borderColor: "rgba(251, 191, 36, 0.35)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10, gap: 8, flexWrap: "wrap" }}>
                    <div>
                      <strong style={{ fontSize: 14 }}>
                        {lang === "fa"
                          ? `ایرادات پیداشده (${windowLabel}) — روی هر مورد کلیک کنید`
                          : `Detected Issues (${windowLabel}) — click any item`}
                      </strong>
                    </div>
                    <span className="cl-pill cl-pill-warn cl-tabular">{earlyWarnings.length}</span>
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {earlyWarnings.slice(0, showAllWarnings ? earlyWarnings.length : 10).map((w) => {
                      const isOpen = expandedIssueId === w.id;
                      const busy =
                        (w.incident && fixingId === w.incident.id) ||
                        (w.netFixId && netFixingKey === w.netFixId);
                      return (
                        <div
                          key={w.id}
                          className={`cl-event-row ${w.severity === "critical" ? "cl-event-crit" : "cl-event-warn"}`}
                        >
                          <div
                            style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, cursor: "pointer" }}
                            onClick={() => setExpandedIssueId(isOpen ? null : w.id)}
                          >
                            <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flexWrap: "wrap" }}>
                              <span className={w.severity === "critical" ? "cl-pill cl-pill-crit" : "cl-pill cl-pill-warn"}>
                                {w.domain}
                              </span>
                              <strong style={{ fontSize: 13 }}>{w.title}</strong>
                            </div>
                            <span className="cl-small cl-soft">{isOpen ? "▲" : "▼"}</span>
                          </div>
                          {isOpen && (
                            <div
                              style={{
                                display: "flex",
                                flexWrap: "wrap",
                                justifyContent: "space-between",
                                alignItems: "center",
                                gap: 10,
                                marginTop: 8,
                                paddingTop: 8,
                                borderTop: "1px solid var(--cl-border)"
                              }}
                            >
                              <span style={{ fontSize: 12.5, color: "var(--cl-text)" }}>{w.oneLine}</span>
                              <div style={{ display: "flex", gap: 8, flexShrink: 0 }}>
                                {w.spaceTab ? (
                                  <button
                                    className="cl-btn cl-btn-primary cl-btn-sm"
                                    onClick={() => openSpaceRam(w.spaceTab as "ram" | "disk")}
                                  >
                                    {w.spaceTab === "ram"
                                      ? lang === "fa" ? "آزادسازی رم" : "Free RAM"
                                      : lang === "fa" ? "آزادسازی فضا" : "Free Space"}
                                  </button>
                                ) : w.netFixId ? (
                                  <button
                                    className="cl-btn cl-btn-primary cl-btn-sm"
                                    disabled={netFixingKey !== null}
                                    onClick={() => handleNetFix(w.netFixId as string)}
                                  >
                                    {busy
                                      ? lang === "fa" ? "در حال رفع..." : "Fixing..."
                                      : lang === "fa" ? "رفع ایراد" : "Fix Issue"}
                                  </button>
                                ) : w.hungPid !== undefined && w.hungName ? (
                                  <button
                                    className="cl-btn cl-btn-primary cl-btn-sm"
                                    onClick={() => handleCloseHung(w.hungPid as number, w.hungName as string)}
                                  >
                                    {lang === "fa" ? "بستن برنامه" : "Close App"}
                                  </button>
                                ) : w.incident ? (
                                  <button
                                    className="cl-btn cl-btn-primary cl-btn-sm"
                                    disabled={fixingId !== null}
                                    onClick={() => handleOpenRepairAssistant(w.incident as Incident)}
                                  >
                                    {busy
                                      ? lang === "fa" ? "در حال رفع..." : "Fixing..."
                                      : hasKnownAutoFix(w.incident) || learnedSolutions.some((s) => s.target_key === targetKeyForIncident(w.incident as Incident))
                                      ? lang === "fa" ? "رفع / راهنمای حل" : "Fix / Guide"
                                      : lang === "fa" ? "بررسی و یادگیری" : "Review / Teach"}
                                  </button>
                                ) : (
                                  <button
                                    className="cl-btn cl-btn-ghost cl-btn-sm"
                                    onClick={() => setPage(w.targetPage)}
                                  >
                                    {lang === "fa" ? "مشاهده ←" : "Open →"}
                                  </button>
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                  {earlyWarnings.length > 10 && (
                    <button
                      className="cl-link-btn cl-small"
                      style={{ marginTop: 8 }}
                      onClick={() => setShowAllWarnings((v) => !v)}
                    >
                      {showAllWarnings
                        ? lang === "fa" ? "نمایش کمتر" : "Show less"
                        : lang === "fa"
                        ? `نمایش همه (+${earlyWarnings.length - 10} مورد دیگر)`
                        : `Show all (+${earlyWarnings.length - 10} more)`}
                    </button>
                  )}
                </div>
              )}

              {/* System Status Box ("Is there a problem?") + Health Score */}
              <div className="cl-grid-home">
                <div
                  className="cl-card"
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    justifyContent: "space-between",
                    gap: 14,
                    borderColor: latest
                      ? "var(--cl-crit-border)"
                      : criticalWarningCount > 0
                      ? "var(--cl-warn-border)"
                      : "var(--cl-ok-border)"
                  }}
                >
                  {latest ? (
                    <>
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                          <span className={pillForSeverity(latest.severity)}>
                            {lang === "fa" ? "مشکلی شناسایی شده" : "Problem Found"}
                          </span>
                          <span className={pillForCategory(latest.category)}>{tr.categories[latest.category]}</span>
                          <span className="cl-small cl-muted">{formatTime(latest.ts_epoch_ms, lang)}</span>
                        </div>
                        <div style={{ fontSize: 17, fontWeight: 700 }}>{pick(latest.title, lang)}</div>
                        <div className="cl-muted">{pick(latest.short_reason, lang)}</div>
                      </div>
                      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 8, paddingTop: 12, borderTop: "1px solid var(--cl-border)" }}>
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <button
                            className="cl-btn cl-btn-primary"
                            disabled={fixingId !== null}
                            onClick={() => handleOpenRepairAssistant(latest)}
                          >
                            {fixingId === latest.id
                              ? lang === "fa" ? "در حال رفع مشکل..." : "Fixing..."
                              : hasKnownAutoFix(latest) || learnedSolutions.some((s) => s.target_key === targetKeyForIncident(latest))
                              ? lang === "fa" ? "حل مشکل (خودکار یا قدم‌به‌قدم)" : "Fix (Auto or Guided)"
                              : lang === "fa" ? "بررسی و آموزش راه‌حل" : "Review / Teach Fix"}
                          </button>
                          <button className="cl-btn cl-btn-ghost" onClick={() => openIncident(latest.id)}>
                            {tr.home.viewStory}
                          </button>
                        </div>
                      </div>
                    </>
                  ) : criticalWarningCount > 0 ? (
                    <>
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <span className="cl-pill cl-pill-crit" style={{ alignSelf: "flex-start" }}>
                          {lang === "fa" ? "خطای بحرانی زنده" : "Critical Issue"}
                        </span>
                        <div style={{ fontSize: 17, fontWeight: 700 }}>
                          {lang === "fa"
                            ? `${criticalWarningCount} مورد بحرانی در لیست بالا نیاز به اقدام دارد`
                            : `${criticalWarningCount} critical item(s) above need action`}
                        </div>
                        <div className="cl-muted">
                          {lang === "fa"
                            ? "روی مورد قرمز در کادر بالا کلیک کنید تا توضیح ساده و دکمه رفع آن را ببینید."
                            : "Click the critical item above for a simple explanation and repair options."}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: 8, paddingTop: 12, borderTop: "1px solid var(--cl-border)" }}>
                        <button className="cl-btn cl-btn-ghost" onClick={() => setPage("incidents")}>
                          {tr.home.viewStory}
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <span className="cl-pill cl-pill-ok" style={{ alignSelf: "flex-start" }}>
                          {lang === "fa" ? "بدون مشکل" : "All Good"}
                        </span>
                        <div style={{ fontSize: 18, fontWeight: 700, color: "var(--cl-ok)" }}>
                          {lang === "fa"
                            ? "سیستم شما فعلاً بدون مشکل داره کار می‌کنه"
                            : "Your system is currently working without any problems."}
                        </div>
                        <div className="cl-small cl-muted">
                          {pastMinorCount > 0
                            ? lang === "fa"
                              ? `هیچ خطای بحرانی فعالی وجود ندارد (${pastMinorCount} هشدار خفیف/گذشته در تب حوادث ثبت شده است).`
                              : `No active critical problems (${pastMinorCount} minor past warning(s) logged in Incidents).`
                            : resolvedIncidents.length > 0
                            ? lang === "fa"
                              ? `${resolvedIncidents.length} مورد قبلاً برطرف و آرشیو شده است.`
                              : `${resolvedIncidents.length} previous issue(s) were repaired and archived.`
                            : lang === "fa"
                            ? `در ${windowLabel} هیچ خطا یا هشدار فعالی ثبت نشده است.`
                            : `No active errors or warnings found in ${windowLabel}.`}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: 8, paddingTop: 12, borderTop: "1px solid var(--cl-border)" }}>
                        <button className="cl-btn cl-btn-ghost" onClick={() => setPage("incidents")}>
                          {tr.home.viewStory}
                        </button>
                      </div>
                    </>
                  )}
                </div>

                <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 14, justifyContent: "space-between" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 14 }}>{tr.home.healthTitle}</div>
                      <span
                        className={
                          snap.health.overall >= 85
                            ? "cl-pill cl-pill-ok"
                            : snap.health.overall >= 65
                            ? "cl-pill cl-pill-warn"
                            : "cl-pill cl-pill-crit"
                        }
                        style={{ marginTop: 8 }}
                      >
                        {pick(snap.health.status, lang)}
                      </span>
                    </div>
                    <HealthGauge score={snap.health.overall} lang={lang} />
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 8, borderTop: "1px solid var(--cl-border)", paddingTop: 12 }}>
                    {(
                      [
                        ["stability", snap.health.stability],
                        ["hardware", snap.health.hardware],
                        ["drivers", snap.health.drivers],
                        ["performance", snap.health.performance],
                        ["network", snap.health.network]
                      ] as const
                    ).map(([k, val]) => (
                      <div key={k} style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                          <span className="cl-muted">{tr.home.metrics[k]}</span>
                          <strong className="cl-tabular" style={{ color: colorForScore(val) }}>{val}</strong>
                        </div>
                        <div className="cl-bar-track cl-bar-thin">
                          <div style={{ width: `${val}%`, background: colorForScore(val), borderRadius: 999 }} />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}

          {page === "live" && (
            <>
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 12, alignItems: "flex-end" }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 18 }}>
                    {lang === "fa" ? "پایش زنده، پروسه‌ها و تمام لاگ‌های ویندوز" : "Live Monitor, Processes & Event Viewer"}
                  </h2>
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button className="cl-btn cl-btn-primary" onClick={() => openSpaceRam("ram")}>
                    <span>{lang === "fa" ? "آزادسازی رم" : "Free RAM"}</span>
                  </button>
                  <button className="cl-btn cl-btn-ghost" onClick={() => openSpaceRam("disk")}>
                    <span>{lang === "fa" ? "آزادسازی دیسک" : "Free Disk"}</span>
                  </button>
                  <button className="cl-btn cl-btn-ghost" onClick={handleRefreshLiveEvents}>
                    <span className={refreshingEvents ? "cl-spin" : ""}><IconScan /></span>
                    <span>{lang === "fa" ? "تازه‌سازی لاگ" : "Refresh Logs"}</span>
                  </button>
                </div>
              </div>

              {/* Active / Hung Processes (Task Manager view) */}
              <div className="cl-card cl-table-wrap">
                <div style={{ padding: "14px 16px 8px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <strong style={{ fontSize: 14 }}>
                    {lang === "fa" ? "پروسه‌های پرمصرف رم و وضعیت پاسخ‌دهی (زنده)" : "Top Processes & Hung Detection (Live)"}
                  </strong>
                  <span className="cl-pill cl-pill-ok cl-tabular">{procs.length}</span>
                </div>
                <table className="cl-table">
                  <thead>
                    <tr>
                      <th>PID</th>
                      <th>{lang === "fa" ? "نام برنامه" : "Process"}</th>
                      <th>RAM (MB)</th>
                      <th>{lang === "fa" ? "وضعیت" : "Status"}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {procs.map((p) => (
                      <tr key={p.pid}>
                        <td className="cl-mono">{p.pid}</td>
                        <td style={{ fontWeight: 600 }}>{p.name}</td>
                        <td className="cl-tabular">{p.ram_mb.toFixed(1)} MB</td>
                        <td>
                          {p.is_hung ? (
                            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                              <span className="cl-pill cl-pill-crit">{lang === "fa" ? "هنگ کرده (Not Responding)" : "Not Responding"}</span>
                              <button
                                className="cl-btn cl-btn-primary cl-btn-sm"
                                onClick={() => handleCloseHung(p.pid, p.name)}
                              >
                                {lang === "fa" ? "بستن برنامه" : "Close App"}
                              </button>
                            </div>
                          ) : (
                            <span className="cl-pill cl-pill-ok">{lang === "fa" ? "فعال" : "Running"}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Filters for Live Event Viewer Feed */}
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", justifyContent: "space-between" }}>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {(["all", "critical", "warning", "info"] as const).map((lv) => (
                    <button key={lv} className={`cl-chip ${liveLevelFilter === lv ? "active" : ""}`} onClick={() => setLiveLevelFilter(lv)}>
                      {lv === "all" ? tr.categories.all : tr.severity[lv]}
                    </button>
                  ))}
                  <span style={{ width: 10 }} />
                  {(["all", "System", "Application", "WER"] as const).map((lg) => (
                    <button key={lg} className={`cl-chip ${liveLogFilter === lg ? "active" : ""}`} onClick={() => setLiveLogFilter(lg)}>
                      {lg === "all" ? (lang === "fa" ? "همه لاگ‌ها" : "All Logs") : lg}
                    </button>
                  ))}
                </div>
                <input
                  className="cl-input"
                  value={liveQuery}
                  onChange={(e) => setLiveQuery(e.target.value)}
                  placeholder={lang === "fa" ? "جستجو در پیام، Provider یا Event ID..." : "Search message, provider, or Event ID..."}
                />
              </div>

              <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {filteredLiveEvents.length === 0 ? (
                  <div className="cl-small cl-muted">{tr.incidents.noMatch}</div>
                ) : (
                  filteredLiveEvents.map((ev) => {
                    const expanded = expandedEventId === ev.id;
                    return (
                      <div
                        key={ev.id}
                        className={`cl-event-row ${ev.level === "critical" ? "cl-event-crit" : ev.level === "warning" ? "cl-event-warn" : "cl-event-info"}`}
                        style={{ cursor: "pointer" }}
                        onClick={() => setExpandedEventId(expanded ? null : ev.id)}
                      >
                        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 8 }}>
                          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                            <span className={pillForSeverity(ev.level)}>{tr.severity[ev.level]}</span>
                            <strong style={{ fontSize: 13 }}>{ev.title}</strong>
                            <span className="cl-mono cl-small cl-soft">{ev.log_name} #{ev.event_id}</span>
                          </div>
                          <span className="cl-small cl-soft cl-tabular">{formatTime(ev.ts_epoch_ms, lang, true)}</span>
                        </div>
                        <div className="cl-small cl-muted" style={expanded ? { whiteSpace: "pre-wrap", paddingTop: 4 } : { overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {ev.message || "—"}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </>
          )}

          {page === "incidents" && (
            <>
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 12, alignItems: "flex-end" }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 18 }}>
                    {tr.incidents.title} ({windowLabel})
                  </h2>
                </div>
                <input className="cl-input" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={tr.incidents.searchPlaceholder} />
              </div>

              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
                <div className="cl-seg">
                  <button
                    className={!showResolvedTab && !showToolboxTab ? "active" : ""}
                    onClick={() => { setShowResolvedTab(false); setShowToolboxTab(false); }}
                  >
                    {lang === "fa"
                      ? `خطاهای فعال (${activeIncidents.length})`
                      : `Active Issues (${activeIncidents.length})`}
                  </button>
                  <button
                    className={showResolvedTab && !showToolboxTab ? "active" : ""}
                    onClick={() => { setShowResolvedTab(true); setShowToolboxTab(false); }}
                  >
                    {lang === "fa"
                      ? `حل‌شده‌ها و گزارش‌ها (${resolvedIncidents.length + fixReports.length})`
                      : `Fixed & Reports (${resolvedIncidents.length + fixReports.length})`}
                  </button>
                  <button
                    className={showToolboxTab ? "active" : ""}
                    onClick={() => { setShowToolboxTab(true); setShowResolvedTab(false); }}
                  >
                    {lang === "fa" ? "جعبه‌ابزار ترمیم" : "Safe Toolbox"}
                  </button>
                </div>

                {!showToolboxTab && (
                  <div style={{ display: "flex", gap: 8, overflowX: "auto", paddingBottom: 4 }}>
                    {(["all", "hardware", "driver", "software", "update", "network"] as const).map((c) => (
                      <button key={c} className={`cl-chip ${catFilter === c ? "active" : ""}`} onClick={() => setCatFilter(c)}>
                        {tr.categories[c]}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {showToolboxTab && (
                <SafeToolboxPanel
                  busyId={toolboxBusy}
                  lang={lang}
                  onRun={handleRunToolbox}
                />
              )}

              {!showToolboxTab && showResolvedTab && learnedSolutions.length > 0 && (
                <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong style={{ fontSize: 14 }}>
                      {lang === "fa" ? "راه‌حل‌های آموخته‌شده از شما (حافظه محلی برنامه)" : "Solutions Learned From You (Local Playbook)"}
                    </strong>
                    <span className="cl-pill cl-pill-teal cl-tabular">{learnedSolutions.length}</span>
                  </div>
                  <div className="cl-grid-2">
                    {learnedSolutions.map((sol) => (
                      <div key={sol.target_key} className="cl-card-sub" style={{ display: "flex", flexDirection: "column", gap: 6, borderInlineStart: "3px solid var(--cl-ok)" }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <strong style={{ fontSize: 13 }}>{sol.problem_title}</strong>
                          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                            <span className="cl-pill cl-pill-info cl-tabular">{sol.times_used}×</span>
                            <button
                              className="cl-link-btn cl-small"
                              style={{ color: "var(--cl-crit)" }}
                              onClick={() => handleDeleteLearned(sol.target_key)}
                            >
                              {lang === "fa" ? "حذف" : "Delete"}
                            </button>
                          </div>
                        </div>
                        {sol.user_context && <div className="cl-small cl-muted">{sol.user_context}</div>}
                        <div className="cl-small cl-soft">{sol.steps.join(lang === "fa" ? " ← " : " → ")}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {!showToolboxTab && showResolvedTab && (resolvedIncidents.length > 0 || fixReports.length > 0) && (
                <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong style={{ fontSize: 14 }}>
                      {lang === "fa" ? "گزارش‌های برطرف کردن انجام‌شده" : "Completed Fix Reports"}
                    </strong>
                    {resolvedMarkers.length > 0 && (
                      <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={handleUnresolveAll}>
                        {lang === "fa" ? "بازگردانی همه به لیست فعال" : "Restore All to Active"}
                      </button>
                    )}
                  </div>
                  <div className="cl-grid-2">
                    {fixReports.slice(0, 6).map((r) => (
                      <button
                        key={r.id}
                        className="cl-card-sub cl-card-interactive"
                        style={{
                          cursor: "pointer",
                          textAlign: "start",
                          fontFamily: "inherit",
                          color: "var(--cl-text)",
                          borderInlineStart: `3px solid ${r.success ? "var(--cl-ok)" : "var(--cl-warn)"}`
                        }}
                        onClick={() => setActiveReport(r)}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginBottom: 4 }}>
                          <span className={r.success ? "cl-pill cl-pill-ok" : "cl-pill cl-pill-warn"}>
                            {r.success ? (lang === "fa" ? "رفع شد" : "Fixed") : (lang === "fa" ? "نیازمند ادمین" : "Needs Admin")}
                          </span>
                          <span className="cl-small cl-soft cl-tabular">{formatTime(r.fixed_at_ms, lang, true)}</span>
                        </div>
                        <div style={{ fontWeight: 600, fontSize: 13 }}>{pick(r.title, lang)}</div>
                        <div className="cl-small cl-muted">{pick(r.actions_summary, lang)}</div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {!showToolboxTab && (
              <div className="cl-grid-incidents">
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {filteredIncidents.length === 0 && <div className="cl-card cl-small cl-muted">{tr.incidents.noMatch}</div>}
                  {filteredIncidents.map((inc) => (
                    <button
                      key={inc.id}
                      className="cl-card cl-card-interactive"
                      style={{
                        cursor: "pointer",
                        textAlign: "start",
                        fontFamily: "inherit",
                        color: "var(--cl-text)",
                        borderColor: selected?.id === inc.id ? "var(--cl-primary)" : "var(--cl-border)"
                      }}
                      onClick={() => {
                        setSelectedId(inc.id);
                        setMobileDetail(true);
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginBottom: 6 }}>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {showResolvedTab && <span className="cl-pill cl-pill-ok">{lang === "fa" ? "حل‌شده" : "Resolved"}</span>}
                          <span className={pillForSeverity(inc.severity)}>{tr.severity[inc.severity]}</span>
                          <span className={pillForCategory(inc.category)}>{tr.categories[inc.category]}</span>
                        </div>
                        <span className="cl-small cl-soft cl-tabular">{formatTime(inc.ts_epoch_ms, lang, true)}</span>
                      </div>
                      <div style={{ fontWeight: 600 }}>{pick(inc.title, lang)}</div>
                      <div className="cl-small cl-muted" style={{ marginTop: 4 }}>{pick(inc.short_reason, lang)}</div>
                    </button>
                  ))}
                </div>

                {selected && (
                  <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                    {mobileDetail && (
                      <button className="cl-btn cl-btn-ghost" style={{ alignSelf: "flex-start" }} onClick={() => setMobileDetail(false)}>
                        {lang === "fa" ? "→ فهرست حوادث" : "← Back to list"}
                      </button>
                    )}
                    <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                        {showResolvedTab && <span className="cl-pill cl-pill-ok">{lang === "fa" ? "حل‌شده" : "Resolved"}</span>}
                        <span className={pillForSeverity(selected.severity)}>{tr.severity[selected.severity]}</span>
                        <span className={pillForCategory(selected.category)}>{tr.categories[selected.category]}</span>
                        <span className="cl-small cl-soft">
                          {tr.incidents.occurrence} <strong style={{ color: "var(--cl-text)" }}>{selected.occurrence_30d}×</strong>
                        </span>
                      </div>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <button
                          className="cl-btn cl-btn-primary"
                          disabled={fixingId !== null}
                          onClick={() => handleOpenRepairAssistant(selected)}
                        >
                          {fixingId === selected.id
                            ? lang === "fa" ? "در حال رفع..." : "Fixing..."
                            : showResolvedTab
                            ? lang === "fa" ? "اجرای مجدد / راهنما" : "Fix / Guide Again"
                            : hasKnownAutoFix(selected) || learnedSolutions.some((s) => s.target_key === targetKeyForIncident(selected))
                            ? lang === "fa" ? "حل مشکل (خودکار یا قدم‌به‌قدم)" : "Fix (Auto or Guided)"
                            : lang === "fa" ? "بررسی و آموزش راه‌حل" : "Review / Teach Fix"}
                        </button>
                        <button className="cl-btn cl-btn-ghost" onClick={() => setExportOpen(true)}>
                          <IconExport />
                          <span>{tr.exportBtn}</span>
                        </button>
                      </div>
                    </div>

                    <div>
                      <h3 style={{ margin: 0, fontSize: 17 }}>{pick(selected.title, lang)}</h3>
                      <div className="cl-small cl-soft" style={{ marginTop: 4 }}>
                        {formatTime(selected.ts_epoch_ms, lang, true)} • {pick(selected.change_context, lang)}
                      </div>
                    </div>

                    <div className="cl-card-sub">
                      <div className="cl-small" style={{ color: "var(--cl-primary)", fontWeight: 700, marginBottom: 4 }}>
                        {tr.incidents.storyTitle}
                      </div>
                      <div style={{ whiteSpace: "pre-wrap" }}>{pick(selected.story, lang)}</div>
                    </div>

                    <div>
                      <strong className="cl-small">{tr.incidents.flightTitle}</strong>
                      <div className="cl-card-sub" style={{ marginTop: 6 }}>
                        {selected.flight_samples.length > 0 ? (
                          <FlightChart samples={selected.flight_samples} lang={lang} />
                        ) : (
                          <div className="cl-small cl-muted">{tr.incidents.noFlight}</div>
                        )}
                      </div>
                    </div>

                    <div>
                      <strong className="cl-small">{tr.incidents.evidenceTitle}</strong>
                      <ul className="cl-small cl-muted" style={{ margin: "6px 0 0", paddingInlineStart: 18 }}>
                        {selected.evidence.map((e, i) => (
                          <li key={i}>{pick(e, lang)}</li>
                        ))}
                      </ul>
                    </div>

                    <div>
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                        <strong className="cl-small">{tr.incidents.stepsTitle}</strong>
                        <span className="cl-small" style={{ color: "var(--cl-ok)" }}>
                          {selected.fix_steps.filter((_, i) => checkedSteps[`${selected.id}-${i}`]).length}/{selected.fix_steps.length} {tr.incidents.stepsDone}
                        </span>
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                        {selected.fix_steps.map((s, idx) => {
                          const key = `${selected.id}-${idx}`;
                          const done = !!checkedSteps[key];
                          return (
                            <label key={key} className="cl-card-sub" style={{ display: "flex", gap: 10, cursor: "pointer", fontSize: 12.5, opacity: done ? 0.65 : 1 }}>
                              <input type="checkbox" checked={done} onChange={(e) => setCheckedSteps({ ...checkedSteps, [key]: e.target.checked })} />
                              <span style={{ textDecoration: done ? "line-through" : "none" }}>{pick(s, lang)}</span>
                            </label>
                          );
                        })}
                      </div>
                    </div>

                    {mode === "expert" && (
                      <div style={{ borderTop: "1px solid var(--cl-border)", paddingTop: 12 }}>
                        <strong className="cl-small" style={{ color: "var(--cl-warn)" }}>{tr.incidents.rawTitle}</strong>
                        <pre className="cl-code-box cl-mono" style={{ marginTop: 8 }}>
                          {`Rule ID:  ${selected.rule_id}
BugCheck: ${selected.bugcheck_hex ?? "N/A"} ${selected.bugcheck_name ?? ""}
Module:   ${selected.suspect_module ?? "N/A"}
Dump:     ${selected.dump ? redactText(selected.dump.path, snap.system, settings.redaction.enabled) : "—"}
Split:    ${selected.split.map((sp) => `${sp.category}=${sp.pct}%`).join(", ")} (confidence=${selected.confidence}%)
Events:   ${selected.raw_events.map((e) => `${e.provider}#${e.event_id}`).join(" | ") || "—"}`}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
              )}
            </>
          )}

          {page === "hardware" && (
            <>
              <div>
                <h2 style={{ margin: 0, fontSize: 18 }}>{tr.hardware.title}</h2>
              </div>
              <div className="cl-grid-4">
                {snap.sensors.map((s) => (
                  <div key={s.id} className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <span className="cl-small cl-muted">{pick(s.label, lang)}</span>
                    <strong style={{ fontSize: 24 }} className="cl-tabular">
                      {s.available && s.value !== null ? `${s.value}${s.unit}` : "—"}
                    </strong>
                    <span className="cl-small cl-soft">{pick(s.note, lang)}</span>
                    {mode === "expert" && <span className="cl-mono cl-small" style={{ color: "var(--cl-primary)" }}>{s.source_api}</span>}
                  </div>
                ))}
              </div>
              <div className="cl-grid-2">
                <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <strong style={{ fontSize: 14 }}>{tr.hardware.smartTitle}</strong>
                    <button className="cl-link-btn cl-small" onClick={() => setPage("disks")}>
                      {lang === "fa" ? "صفحه کامل دیسک‌ها ←" : "Full Disk Health →"}
                    </button>
                  </div>
                  {snap.disks.map((d) => (
                    <div key={d.device_name} className="cl-card-sub" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                        <strong>{d.model}</strong>
                        <span className={d.status === "critical" ? "cl-pill cl-pill-crit" : "cl-pill cl-pill-ok"}>
                          {d.status === "critical" ? tr.hardware.watch : tr.hardware.healthy}
                        </span>
                      </div>
                      <div className="cl-small cl-muted">
                        {d.health_pct !== null ? `${d.health_pct}%` : "—"} • {d.temp_c !== null ? `${d.temp_c}°C` : "—"} • {d.bus_type}
                      </div>
                    </div>
                  ))}
                </div>
                <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <strong style={{ fontSize: 14 }}>{tr.hardware.eventsTitle}</strong>
                  <div className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between" }}>
                    <span>WHEA-Logger (30d)</span>
                    <strong className="cl-tabular">{snap.whea_count_30d}</strong>
                  </div>
                  <div className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between" }}>
                    <span>Kernel-Power 41 (30d)</span>
                    <strong className="cl-tabular">{snap.kernel_power_41_30d}</strong>
                  </div>
                  <div className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between" }}>
                    <span>WER / LiveKernelEvent (30d)</span>
                    <strong className="cl-tabular">{snap.wer_reports_30d} / {snap.live_kernel_events_30d}</strong>
                  </div>
                  <div className="cl-card-sub cl-small cl-muted">{pick(snap.ram_diag_status, lang)}</div>
                </div>
              </div>
            </>
          )}

          {page === "disks" && (
            <DiskHealthPage
              report={diskReport}
              scanning={diskScanning}
              smartLoading={smartLoading}
              fixing={fixingId !== null}
              error={diskError}
              recyclingPath={recyclingPath}
              kp41Count30d={snap.kernel_power_41_30d}
              largeFiles={largeFiles}
              largeScanning={largeScanning}
              lang={lang}
              mode={mode}
              onRefresh={handleFetchDiskHealth}
              onReadSmart={handleReadFullSmart}
              onRunDiskScan={handleRunDiskScan}
              onCleanTemp={handleCleanTempFiles}
              onScanLargeFiles={handleScanLargeFiles}
              onRevealFile={handleRevealFile}
              onOpenCleanup={() => openSpaceRam("disk")}
              onRecycleFile={handleRecycleFile}
            />
          )}

          {page === "drivers" && (
            <>
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                <h2 style={{ margin: 0, fontSize: 18 }}>{tr.drivers.title}</h2>
                <input
                  className="cl-input"
                  value={driverQuery}
                  onChange={(e) => setDriverQuery(e.target.value)}
                  placeholder={lang === "fa" ? "جستجوی درایور، ماژول یا سازنده..." : "Search driver, module, or provider..."}
                />
              </div>

              <div className="cl-driver-stats" role="group" aria-label={lang === "fa" ? "فیلتر وضعیت درایورها" : "Driver status summary filters"}>
                <button
                  className={`cl-stat-btn ${driverFilter === "all" ? "active" : ""}`}
                  onClick={() => setDriverFilter("all")}
                  aria-pressed={driverFilter === "all"}
                >
                  <span className="cl-small cl-muted">{lang === "fa" ? "کل درایورها" : "Total Drivers"}</span>
                  <span className="cl-stat-val">{driverStats.all}</span>
                </button>
                <button
                  className={`cl-stat-btn ok ${driverFilter === "running" ? "active" : ""}`}
                  onClick={() => setDriverFilter("running")}
                  aria-pressed={driverFilter === "running"}
                >
                  <span className="cl-small cl-muted">{lang === "fa" ? "وصل شده / فعال" : "Connected / Running"}</span>
                  <span className="cl-stat-val" style={{ color: "var(--cl-ok)" }}>{driverStats.running}</span>
                </button>
                <button
                  className={`cl-stat-btn crit ${driverFilter === "missing" ? "active" : ""}`}
                  onClick={() => setDriverFilter("missing")}
                  aria-pressed={driverFilter === "missing"}
                >
                  <span className="cl-small cl-muted">{lang === "fa" ? "نصب نشده" : "Not Installed"}</span>
                  <span className="cl-stat-val" style={{ color: driverStats.missing > 0 ? "var(--cl-crit)" : "var(--cl-text)" }}>{driverStats.missing}</span>
                </button>
                <button
                  className={`cl-stat-btn warn ${driverFilter === "stopped" ? "active" : ""}`}
                  onClick={() => setDriverFilter("stopped")}
                  aria-pressed={driverFilter === "stopped"}
                >
                  <span className="cl-small cl-muted">{lang === "fa" ? "متوقف" : "Stopped"}</span>
                  <span className="cl-stat-val" style={{ color: "var(--cl-warn)" }}>{driverStats.stopped}</span>
                </button>
                <button
                  className={`cl-stat-btn ok ${driverFilter === "signed_ok" ? "active" : ""}`}
                  onClick={() => setDriverFilter("signed_ok")}
                  aria-pressed={driverFilter === "signed_ok"}
                >
                  <span className="cl-small cl-muted">{lang === "fa" ? "امضاشده و سالم" : "Signed & Healthy"}</span>
                  <span className="cl-stat-val" style={{ color: "var(--cl-ok)" }}>{driverStats.signed_ok}</span>
                </button>
              </div>

              {(driverStats.unsigned > 0 || driverStats.error > 0 || driverStats.unknown > 0 || driverFilter !== "all" || driverQuery.trim() !== "") && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                  {driverStats.error > 0 && (
                    <button
                      className={`cl-chip ${driverFilter === "error" ? "active" : ""}`}
                      aria-pressed={driverFilter === "error"}
                      onClick={() => setDriverFilter(driverFilter === "error" ? "all" : "error")}
                    >
                      {lang === "fa" ? `خطادار / مرتبط: ${driverStats.error}` : `Errors / Linked: ${driverStats.error}`}
                    </button>
                  )}
                  {driverStats.unsigned > 0 && (
                    <button
                      className={`cl-chip ${driverFilter === "unsigned" ? "active" : ""}`}
                      aria-pressed={driverFilter === "unsigned"}
                      onClick={() => setDriverFilter(driverFilter === "unsigned" ? "all" : "unsigned")}
                    >
                      {lang === "fa" ? `بدون امضا: ${driverStats.unsigned}` : `Unsigned: ${driverStats.unsigned}`}
                    </button>
                  )}
                  {driverStats.unknown > 0 && (
                    <button
                      className={`cl-chip ${driverFilter === "unknown" ? "active" : ""}`}
                      aria-pressed={driverFilter === "unknown"}
                      onClick={() => setDriverFilter(driverFilter === "unknown" ? "all" : "unknown")}
                    >
                      {lang === "fa" ? `امضا بررسی‌نشده (سیستمی): ${driverStats.unknown}` : `Unverified (system): ${driverStats.unknown}`}
                    </button>
                  )}
                  {(driverFilter !== "all" || driverQuery.trim() !== "") && (
                    <button
                      className="cl-link-btn cl-small"
                      onClick={() => { setDriverFilter("all"); setDriverQuery(""); }}
                    >
                      {lang === "fa" ? "نمایش همه" : "Show all"}
                    </button>
                  )}
                </div>
              )}

              <div className="cl-card">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 10 }}>
                  <strong style={{ fontSize: 13.5 }}>
                    {lang === "fa" ? "فهرست درایورها" : "Driver Inventory"}
                  </strong>
                  <span className="cl-pill cl-pill-info cl-tabular">
                    {filteredDrivers.length} / {driverStats.all}
                  </span>
                </div>
                <div className="cl-table-wrap">
                  <table className="cl-table">
                    <thead>
                      <tr>
                        <th>{tr.drivers.colDriver}</th>
                        <th>{tr.drivers.colVersion}</th>
                        <th>{tr.drivers.colDate}</th>
                        <th>{tr.drivers.colStatus}</th>
                        <th>{tr.drivers.colLink}</th>
                        <th>{lang === "fa" ? "اقدام" : "Action"}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredDrivers.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="cl-small cl-muted" style={{ textAlign: "center", padding: 18 }}>
                            {tr.incidents.noMatch}
                          </td>
                        </tr>
                      ) : (
                        filteredDrivers.map((d, i) => {
                          const st = d.state ?? "unknown";
                          const isMissing = Boolean(d.is_missing_driver || d.status_code === 28 || st === "missing");
                          const sigKnown = Boolean(d.signature_known);
                          const isActionable =
                            isMissing ||
                            d.has_error ||
                            d.linked_incident_ids.length > 0 ||
                            (sigKnown && !d.is_signed);
                          const codeHint = driverCodeHint(d, lang);
                          const stateClass = isMissing
                            ? "cl-pill cl-pill-crit"
                            : st === "running"
                            ? "cl-pill cl-pill-ok"
                            : st === "stopped"
                            ? "cl-pill cl-pill-warn"
                            : "cl-pill cl-pill-info";
                          const stateLabel = isMissing
                            ? lang === "fa" ? "نصب نشده" : "Missing"
                            : st === "running"
                            ? lang === "fa" ? "فعال" : "Running"
                            : st === "stopped"
                            ? lang === "fa" ? "متوقف" : "Stopped"
                            : lang === "fa" ? "نامشخص" : "Unknown";
                          const integClass =
                            isMissing || d.has_error || d.linked_incident_ids.length > 0
                              ? "cl-pill cl-pill-crit"
                              : sigKnown && !d.is_signed
                              ? "cl-pill cl-pill-warn"
                              : sigKnown && d.is_signed
                              ? "cl-pill cl-pill-ok"
                              : "cl-pill cl-pill-info";
                          const integLabel = isMissing
                            ? "Code 28"
                            : d.has_error
                            ? `Code ${d.status_code}`
                            : d.linked_incident_ids.length > 0
                            ? tr.drivers.linked
                            : sigKnown && !d.is_signed
                            ? tr.drivers.unsigned
                            : sigKnown && d.is_signed
                            ? tr.drivers.clean
                            : lang === "fa" ? "بررسی نشده" : "Unverified";
                          return (
                            <tr key={`${d.module_name || d.display_name}-${i}`}>
                              <td>
                                <strong>{d.display_name}</strong>
                                {mode === "expert" && d.module_name && (
                                  <div className="cl-mono cl-small cl-soft">{d.module_name}</div>
                                )}
                              </td>
                              <td className="cl-mono">{d.version || "—"}</td>
                              <td className="cl-muted">{d.driver_date ?? "—"}</td>
                              <td>
                                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                                  <span className={stateClass}>{stateLabel}</span>
                                  {!isMissing && <span className={integClass}>{integLabel}</span>}
                                </div>
                                {codeHint && (
                                  <div className="cl-small cl-muted" style={{ marginTop: 4 }}>
                                    {codeHint}
                                  </div>
                                )}
                              </td>
                              <td className="cl-mono">{d.linked_incident_ids[0] ?? (isMissing ? "Code 28" : "—")}</td>
                              <td>
                                {isActionable ? (
                                  <button
                                    type="button"
                                    className="cl-btn cl-btn-ghost cl-btn-sm"
                                    style={{ whiteSpace: "nowrap" }}
                                    onClick={() => handleOpenRepairAssistant(buildDriverIncident(d))}
                                  >
                                    {lang === "fa" ? "بررسی / رفع" : "Review / Fix"}
                                  </button>
                                ) : (
                                  <span className="cl-muted">—</span>
                                )}
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <strong style={{ fontSize: 14 }}>{tr.drivers.updatesTitle}</strong>
                {snap.updates.length === 0 ? (
                  <div className="cl-small cl-muted">
                    {lang === "fa" ? "آپدیت اخیری ثبت نشده است." : "No recent Windows updates recorded."}
                  </div>
                ) : (
                  snap.updates.map((u) => (
                    <div key={u.kb_id} className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, fontSize: 12.5 }}>
                      <span>{u.title}</span>
                      <span className="cl-soft">{formatTime(u.installed_at_ms, lang)}</span>
                    </div>
                  ))
                )}
              </div>
            </>
          )}

          {page === "network" && (
            <NetworkDoctorPage
              report={netReport}
              reachability={reachability}
              dnsCatalog={dnsCatalog}
              dnsBenchmark={dnsBenchmark}
              dnsBenchmarking={dnsBenchmarking}
              mtuReport={mtuReport}
              mtuRunning={mtuRunning}
              tracert={tracert}
              tracertRunning={tracertRunning}
              scanning={netScanning}
              reachScanning={reachScanning}
              fixingKey={netFixingKey}
              lang={lang}
              networkEvents={snap.network_events}
              onScan={() => {
                handleRunNetProbe();
                handleRunReachability();
              }}
              onCheckReachability={handleRunReachability}
              onRunDnsBenchmark={handleRunDnsBenchmark}
              onRunMtuDiscovery={handleRunMtuDiscovery}
              onRunTracert={handleRunTracert}
              onFix={handleNetFix}
              onFixAll={handleFixAllNet}
              onUndo={handleNetUndo}
            />
          )}

          {page === "perf" && (
            <>
              <div>
                <h2 style={{ margin: 0, fontSize: 18 }}>{tr.perf.title}</h2>
              </div>
              <div className="cl-grid-2">
                <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong style={{ fontSize: 14 }}>{tr.perf.startupTitle}</strong>
                    <span className="cl-pill cl-pill-info cl-tabular">{snap.startup_apps.length}</span>
                  </div>
                  <div className="cl-scroll-card-list">
                    {snap.startup_apps.length === 0 ? (
                      <div className="cl-small cl-muted">
                        {lang === "fa" ? "برنامه استارتاپی پیدا نشد." : "No startup apps detected."}
                      </div>
                    ) : (
                      snap.startup_apps.map((a, i) => (
                        <div key={`${a.name}-${i}`} className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, fontSize: 12.5 }}>
                          <span style={{ minWidth: 0, overflowWrap: "anywhere" }}>{a.name}</span>
                          <span className={a.impact === "high" ? "cl-pill cl-pill-crit" : "cl-pill cl-pill-ok"} style={{ flexShrink: 0 }}>
                            {a.impact === "high" ? tr.perf.high : tr.perf.low}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
                <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <strong style={{ fontSize: 14 }}>{tr.perf.networkTitle}</strong>
                      <span className="cl-pill cl-pill-info cl-tabular">
                        {snap.network_events.length > 15 ? `15 / ${snap.network_events.length}` : snap.network_events.length}
                      </span>
                    </div>
                    <button className="cl-link-btn cl-small" style={{ whiteSpace: "nowrap" }} onClick={openNetworkTab}>
                      {lang === "fa" ? "دکتر کامل اینترنت ←" : "Open Internet Doctor →"}
                    </button>
                  </div>
                  <div className="cl-scroll-card-list">
                    {snap.network_events.length === 0 ? (
                      <div className="cl-small cl-muted">
                        {lang === "fa" ? "رویداد قطع شبکه یا DNS در لاگ‌های اخیر ثبت نشده است." : "No recent network or DNS drop events found."}
                      </div>
                    ) : (
                      snap.network_events.slice(0, 15).map((ne, i) => (
                        <div
                          key={`${ne.ts_epoch_ms}-${ne.adapter}-${i}`}
                          className="cl-card-sub"
                          style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8, fontSize: 12.5 }}
                        >
                          <div style={{ minWidth: 0, overflowWrap: "anywhere" }}>
                            <strong dir="ltr" style={{ unicodeBidi: "isolate" }}>{ne.adapter}</strong> — {pick(ne.summary, lang)}
                            <div className="cl-small cl-soft cl-tabular" dir={lang === "fa" ? "rtl" : "ltr"} style={{ unicodeBidi: "isolate" }}>
                              {formatTime(ne.ts_epoch_ms, lang, true)}
                            </div>
                          </div>
                          <span className={pillForSeverity(ne.severity)} style={{ flexShrink: 0 }}>
                            {tr.severity[ne.severity]}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
              <div className="cl-card">
                <strong style={{ fontSize: 14 }}>{tr.perf.recorderTitle}</strong>
                <div className="cl-small cl-muted" style={{ marginTop: 6 }}>
                  {lang === "fa"
                    ? `در ۲۴ ساعت اخیر، نرخ ثبت ${snap.burst_events_24h} بار (${snap.burst_seconds_24h} ثانیه) به حالت دقیق ۱ ثانیه تغییر کرد.`
                    : `Over the past 24h, adaptive capture switched to 1s mode ${snap.burst_events_24h} times (${snap.burst_seconds_24h}s total).`}
                </div>
              </div>
            </>
          )}

          {page === "settings" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 720 }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 18 }}>{tr.settings.title}</h2>
                <div className="cl-small cl-muted">{tr.settings.subtitle}</div>
              </div>
              <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <strong>{lang === "fa" ? "حالت نمایش پیش‌فرض" : "Default View Mode"}</strong>
                <div className="cl-seg" style={{ alignSelf: "flex-start" }}>
                  <button className={settings.default_mode === "simple" ? "active" : ""} onClick={() => { setMode("simple"); updateSettings({ ...settings, default_mode: "simple" }); }}>
                    {tr.simple}
                  </button>
                  <button className={settings.default_mode === "expert" ? "active" : ""} onClick={() => { setMode("expert"); updateSettings({ ...settings, default_mode: "expert" }); }}>
                    {tr.expert}
                  </button>
                </div>
              </div>
              <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <strong>{tr.settings.retentionTitle}</strong>
                <div className="cl-small cl-muted">{tr.settings.retentionDesc}</div>
                <div className="cl-grid-2">
                  <label className="cl-small">
                    <div style={{ display: "flex", justifyContent: "space-between" }}>
                      <span>{tr.settings.maxDays}</span>
                      <strong>{settings.retention.max_days} {tr.settings.days}</strong>
                    </div>
                    <input type="range" min={14} max={365} style={{ width: "100%" }} value={settings.retention.max_days} onChange={(e) => updateSettings({ ...settings, retention: { ...settings.retention, max_days: Number(e.target.value) } })} />
                  </label>
                  <label className="cl-small">
                    <div style={{ display: "flex", justifyContent: "space-between" }}>
                      <span>{tr.settings.maxMb}</span>
                      <strong>{settings.retention.max_mb} {tr.settings.mb}</strong>
                    </div>
                    <input type="range" min={100} max={1000} step={50} style={{ width: "100%" }} value={settings.retention.max_mb} onChange={(e) => updateSettings({ ...settings, retention: { ...settings.retention, max_mb: Number(e.target.value) } })} />
                  </label>
                </div>
              </div>
              <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <strong>{tr.settings.notifTitle}</strong>
                {(
                  [
                    ["on_crash_or_reboot", tr.settings.onCrash],
                    ["on_high_temp", tr.settings.onTemp],
                    ["on_ssd_degraded", tr.settings.onSsd],
                    ["on_recurring_crash", tr.settings.onRepeat]
                  ] as const
                ).map(([key, label]) => (
                  <label key={key} className="cl-small" style={{ display: "flex", justifyContent: "space-between", cursor: "pointer" }}>
                    <span>{label}</span>
                    <input type="checkbox" checked={settings.notifications[key]} onChange={(e) => updateSettings({ ...settings, notifications: { ...settings.notifications, [key]: e.target.checked } })} />
                  </label>
                ))}
                <label className="cl-small" style={{ borderTop: "1px solid var(--cl-border)", paddingTop: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <span>{tr.settings.tempThr}</span>
                    <strong style={{ color: "var(--cl-warn)" }}>{settings.notifications.gpu_temp_threshold_c}°C</strong>
                  </div>
                  <input type="range" min={70} max={95} style={{ width: "100%" }} value={settings.notifications.gpu_temp_threshold_c} onChange={(e) => updateSettings({ ...settings, notifications: { ...settings.notifications, gpu_temp_threshold_c: Number(e.target.value) } })} />
                </label>
              </div>
              <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <strong>{tr.settings.privacyTitle}</strong>
                <label className="cl-small" style={{ display: "flex", justifyContent: "space-between", cursor: "pointer" }}>
                  <span>{tr.settings.redactDefault}</span>
                  <input type="checkbox" checked={settings.redaction.enabled} onChange={(e) => updateSettings({ ...settings, redaction: { ...settings.redaction, enabled: e.target.checked } })} />
                </label>
                <div className="cl-card-sub cl-small" style={{ color: "var(--cl-ok)" }}>{tr.settings.readOnlyBadge}</div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                  {!confirmClear ? (
                    <button className="cl-btn cl-btn-danger-ghost" onClick={() => setConfirmClear(true)}>
                      {tr.settings.clearBtn}
                    </button>
                  ) : (
                    <>
                      <button
                        className="cl-btn cl-btn-danger-ghost"
                        onClick={async () => {
                          setConfirmClear(false);
                          try {
                            await clearHistory();
                            setLiveEvents([]);
                            setNewEventsCount(0);
                            setResolvedMarkers([]);
                            setFixReports([]);
                            showToast(tr.settings.cleared);
                            runInitialPipeline(windowHours);
                          } catch (err) {
                            showToast(err instanceof Error ? err.message : String(err));
                          }
                        }}
                      >
                        {lang === "fa" ? "تأیید پاک‌سازی کامل" : "Confirm Clear All"}
                      </button>
                      <button className="cl-btn cl-btn-ghost" onClick={() => setConfirmClear(false)}>
                        {lang === "fa" ? "انصراف" : "Cancel"}
                      </button>
                    </>
                  )}
                </div>
              </div>
              <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong>{lang === "fa" ? "به‌روزرسانی برنامه" : "App Updates"}</strong>
                    <span className="cl-pill cl-pill-info cl-mono">v{updateResult?.current_version ?? "1.7.0"}</span>
                  </div>
                  <button
                    type="button"
                    className="cl-btn cl-btn-ghost cl-btn-sm"
                    style={{ whiteSpace: "nowrap" }}
                    disabled={updateChecking}
                    onClick={handleCheckUpdate}
                  >
                    {updateChecking && <span className="cl-spin"><IconScan /></span>}
                    <span>
                      {updateChecking
                        ? lang === "fa" ? "در حال بررسی..." : "Checking..."
                        : updateResult?.status === "error"
                        ? lang === "fa" ? "تلاش مجدد" : "Retry"
                        : lang === "fa" ? "بررسی آپدیت" : "Check for Update"}
                    </span>
                  </button>
                </div>
                <div className="cl-small cl-muted">
                  {lang === "fa"
                    ? "بررسی آپدیت فقط با کلیک شما به api.github.com متصل می‌شود (بدون چک خودکار در شروع برنامه، بدون دانلود یا اجرای خودکار فایل)."
                    : "Update checks only contact api.github.com when you click the button (no startup checks, no automatic downloads or installs)."}
                </div>
                {updateResult && (
                  <div className="cl-card-sub" role="status" aria-live="polite" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                      <span
                        className={
                          updateResult.status === "update_available"
                            ? "cl-pill cl-pill-ok"
                            : updateResult.status === "up_to_date"
                            ? "cl-pill cl-pill-teal"
                            : updateResult.status === "rate_limited"
                            ? "cl-pill cl-pill-warn"
                            : updateResult.status === "no_releases"
                            ? "cl-pill cl-pill-info"
                            : "cl-pill cl-pill-crit"
                        }
                      >
                        {updateResult.status === "update_available" && updateResult.latest_version
                          ? lang === "fa"
                            ? `نسخه جدید: v${updateResult.latest_version}`
                            : `Update Available: v${updateResult.latest_version}`
                          : updateResult.status === "up_to_date"
                          ? lang === "fa" ? "به‌روز است" : "Up to Date"
                          : updateResult.status === "no_releases"
                          ? lang === "fa" ? "انتشاری موجود نیست" : "No Releases Yet"
                          : updateResult.status === "rate_limited"
                          ? lang === "fa" ? "محدودیت نرخ API" : "Rate Limited"
                          : lang === "fa" ? "خطا در بررسی" : "Check Failed"}
                      </span>
                      <span className="cl-small cl-soft">{formatTime(updateResult.checked_at_ms, lang)}</span>
                    </div>
                    <div className="cl-small">{pick(updateResult.message, lang)}</div>
                    {updateResult.status === "update_available" && (
                      <>
                        {updateResult.release_name && (
                          <div className="cl-small" dir="auto">
                            <strong>{updateResult.release_name}</strong>
                            {updateResult.published_at && (
                              <span className="cl-soft cl-mono"> • {updateResult.published_at.slice(0, 10)}</span>
                            )}
                          </div>
                        )}
                        {updateResult.setup_asset_name && (
                          <div className="cl-small cl-muted cl-mono">
                            {updateResult.setup_asset_name}
                            {updateResult.setup_asset_size_bytes !== null
                              ? ` (${(updateResult.setup_asset_size_bytes / (1024 * 1024)).toFixed(2)} MB)`
                              : ""}
                          </div>
                        )}
                        {updateResult.notes && (
                          <div
                            className="cl-small cl-muted"
                            dir="auto"
                            style={{
                              whiteSpace: "pre-wrap",
                              wordBreak: "break-word",
                              maxHeight: 160,
                              overflowY: "auto",
                              borderTop: "1px solid var(--cl-border)",
                              paddingTop: 8
                            }}
                          >
                            {updateResult.notes}
                          </div>
                        )}
                      </>
                    )}
                    {updateResult.release_url && (
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className={updateResult.status === "update_available" ? "cl-btn cl-btn-primary cl-btn-sm" : "cl-btn cl-btn-ghost cl-btn-sm"}
                          style={{ whiteSpace: "nowrap" }}
                          onClick={() => handleOpenUpdateUrl(updateResult.release_url!)}
                        >
                          {updateResult.status === "update_available"
                            ? lang === "fa" ? "دانلود از GitHub" : "Download from GitHub"
                            : lang === "fa" ? "صفحه Releases در GitHub" : "Open GitHub Releases"}
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </main>
      </div>

      {exportOpen && selected && (
        <ExportModal
          incident={selected}
          system={snap.system}
          lang={lang}
          redact={settings.redaction.enabled}
          onToggleRedact={(v) => updateSettings({ ...settings, redaction: { ...settings.redaction, enabled: v } })}
          onClose={() => setExportOpen(false)}
        />
      )}

      {assistantIncident && (
        <RepairAssistantModal
          incident={assistantIncident}
          targetKey={targetKeyForIncident(assistantIncident)}
          learned={learnedSolutions.find(
            (s) => s.target_key === targetKeyForIncident(assistantIncident)
          )}
          isAdmin={!!snap.is_admin}
          fixing={fixingId !== null || toolboxBusy !== null}
          lang={lang}
          onRunAutoFix={() => handleFixIncident(assistantIncident)}
          onCreateRestorePoint={() => handleRunToolbox("create-restore-point")}
          onVerifyState={handleVerifyIncidentState}
          onCompleteGuided={handleCompleteGuided}
          onSaveLearned={handleSaveLearned}
          onDeleteLearned={handleDeleteLearned}
          onClose={() => setAssistantIncident(null)}
        />
      )}

      {activeReport && (
        <FixReportModal
          report={activeReport}
          lang={lang}
          onRequestAdmin={handleRequestAdmin}
          onClose={() => setActiveReport(null)}
        />
      )}

      {spaceRamTab && (
        <SpaceRamModal
          initialTab={spaceRamTab}
          ramReport={ramReport}
          cleanupReport={cleanupReport}
          ramLoading={ramScanLoading}
          diskLoading={cleanupScanLoading}
          busy={spaceRamBusy}
          recyclingPath={recyclingPath}
          lang={lang}
          onScanRam={handleScanRam}
          onScanDisk={handleScanDiskCleanup}
          onCloseApps={handleCloseSelectedApps}
          onRunCleanup={handleRunDiskCleanup}
          onOpenTaskMgr={handleOpenTaskMgr}
          onRevealFile={handleRevealFile}
          onRecycleFile={handleRecycleFile}
          onClose={() => setSpaceRamTab(null)}
        />
      )}

      {toast && <div className="cl-toast" role="status" aria-live="polite">{toast}</div>}
    </div>
  );
}
