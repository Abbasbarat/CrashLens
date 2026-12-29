import type { Category, Language, Severity } from "../types";

export const TRANSLATIONS = {
  fa: {
    brandSub: "",
    previewBanner: "حالت پیش‌نمایش (خارج از Tauri) — داده‌های نمونه • ۱۰۰٪ آفلاین",
    serviceActive: "سرویس فعال",
    serviceStopped: "توقف سرویس",
    serviceRate: "۵ث ← ۱ث زیر فشار",
    simple: "ساده",
    expert: "تخصصی (IT)",
    scanNow: "اسکن سریع",
    scanning: "در حال اسکن...",
    exportBtn: "خروجی / کپی",
    lastScan: "آخرین اسکن:",
    nav: {
      home: "خانه",
      live: "پایش زنده و لاگ‌ها",
      incidents: "حوادث و خط زمانی",
      hardware: "سخت‌افزار و سنسورها",
      drivers: "درایورها و آپدیت‌ها",
      perf: "عملکرد و شبکه",
      settings: "تنظیمات و حریم خصوصی"
    },
    categories: {
      all: "همه",
      hardware: "سخت‌افزار",
      driver: "درایور",
      software: "نرم‌افزار",
      update: "آپدیت",
      network: "شبکه",
      unknown: "نامشخص"
    } as Record<Category | "all", string>,
    severity: {
      critical: "بحرانی",
      warning: "هشدار",
      info: "اطلاع"
    } as Record<Severity, string>,
    home: {
      latest: "آخرین حادثه ثبت‌شده",
      viewStory: "مشاهده مشکلات و راهنمای حل",
      healthTitle: "امتیاز سلامت سیستم",
      healthSub: "",
      splitTitle: "تفکیک احتمالی ریشه",
      confidence: "اطمینان",
      readOnlyNote: "CrashLens ۱۰۰٪ آفلاین است و اصلاحات را تنها پس از کلیک و تأیید مستقیم شما اجرا می‌کند.",
      quickTimeline: "خط زمانی سریع یکپارچه",
      seeAll: "مشاهده همه",
      noIncidents: "هیچ حادثه بحرانی ثبت نشده است.",
      metrics: {
        stability: "پایداری و کرش‌ها",
        hardware: "سخت‌افزار",
        drivers: "درایور و آپدیت",
        performance: "عملکرد و بوت",
        network: "شبکه"
      }
    },
    incidents: {
      title: "حوادث و خط زمانی یکپارچه",
      subtitle: "همبستگی خودکار Event Viewer، Minidump، Flight Recorder، درایورها و آپدیت‌های ویندوز",
      searchPlaceholder: "جستجو در عنوان، ماژول یا کد خطا...",
      storyTitle: "چه اتفاقی افتاد؟",
      flightTitle: "جعبه سیاه ۶۰ ثانیه قبل از حادثه (Flight Recorder)",
      evidenceTitle: "شواهد کلیدی",
      stepsTitle: "راهنمای حل قدم‌به‌قدم (یا استفاده از «برطرف کردن خودکار»)",
      rawTitle: "شواهد فنی خام و هدر Dump (IT/Debug)",
      occurrence: "تکرار در ۳۰ روز:",
      stepsDone: "انجام شد",
      noMatch: "موردی با این فیلتر پیدا نشد.",
      noFlight: "برای این حادثه قدیمی نمونه Flight Recorder ذخیره نشده است."
    },
    hardware: {
      title: "سخت‌افزار و سنسورهای رسمی",
      subtitle: "فقط از APIهای امن ویندوز و NVML/AMD (بدون درایور کرنل جانبی؛ ایمن در برابر آنتی‌ویروس و Anti-Cheat)",
      honestNote: "سیاست صداقت فنی: دمای تک‌هسته CPU و مادربرد بدون درایور کرنل روی بیشتر سیستم‌ها در دسترس نیست و CrashLens هرگز داده ساختگی نمایش نمی‌دهد.",
      smartTitle: "وضعیت SMART حافظه‌های ذخیره‌سازی",
      eventsTitle: "رخدادهای سخت‌افزاری (WHEA و تغذیه)",
      healthy: "سالم",
      watch: "نیازمند توجه"
    },
    drivers: {
      title: "درایورها و آپدیت‌های ویندوز",
      subtitle: "تشخیص درایورهای خطادار، بدون امضا و متصل به کرش‌های ثبت‌شده",
      colDriver: "درایور / ماژول",
      colVersion: "نسخه",
      colDate: "تاریخ",
      colStatus: "وضعیت",
      colLink: "ارتباط",
      linked: "مرتبط با کرش",
      clean: "امضاشده و سالم",
      unsigned: "بدون امضا",
      updatesTitle: "آپدیت‌های اخیر Windows Update"
    },
    perf: {
      title: "عملکرد و بوت",
      subtitle: "زمان‌بندی بوت، برنامه‌های استارتاپ و نرخ تطبیقی Flight Recorder",
      bootTitle: "زمان‌بندی آخرین بوت",
      totalBoot: "کل زمان بوت:",
      seconds: "ثانیه",
      startupTitle: "برنامه‌های استارتاپ",
      recorderTitle: "نرخ تطبیقی Flight Recorder (۲۴ ساعت اخیر)",
      networkTitle: "رویدادهای شبکه و DNS",
      high: "اثر بالا",
      low: "اثر کم"
    },
    settings: {
      title: "تنظیمات، ذخیره‌سازی و حریم خصوصی",
      subtitle: "۱۰۰٪ آفلاین و محلی — هیچ داده‌ای از سیستم خارج نمی‌شود.",
      retentionTitle: "نگهداری تاریخچه محلی (SQLite)",
      retentionDesc: "سقف ترکیبی زمان و حجم دیسک (هرکدام زودتر پر شد، قدیمی‌ترین داده‌ها حذف می‌شوند).",
      maxDays: "حداکثر روز نگهداری",
      maxMb: "حداکثر حجم روی دیسک",
      days: "روز",
      mb: "مگابایت",
      notifTitle: "اعلان‌های هوشمند System Tray",
      onCrash: "اعلان فوری بعد از کرش یا ری‌استارت ناگهانی",
      onTemp: "هشدار پیشگیرانه دمای بالا",
      onSsd: "هشدار افت سلامت SSD / SMART",
      onRepeat: "هشدار تکرار کرش در ۳۰ روز اخیر",
      tempThr: "آستانه هشدار دمای GPU",
      privacyTitle: "حریم خصوصی و خروجی",
      redactDefault: "مخفی‌سازی پیش‌فرض اطلاعات شخصی در PDF و کپی متنی",
      readOnlyBadge: "حالت سرویس: مانیتورینگ فقط‌خواندنی • ترمیم فقط با تأیید مستقیم شما",
      clearBtn: "پاک‌سازی تاریخچه محلی",
      cleared: "تاریخچه محلی پاک شد.",
      saved: "تنظیمات ذخیره شد."
    },
    exportModal: {
      title: "خروجی گزارش حادثه",
      subtitle: "مناسب برای نگهداری شخصی یا ارسال به تعمیرکار / پشتیبانی",
      redact: "مخفی‌سازی اطلاعات شخصی (نام کاربر، نام سیستم، IP و مسیرهای شخصی)",
      pdfTab: "پیش‌نمایش PDF (RTL/LTR)",
      textTab: "خلاصه متنی قابل کپی",
      copy: "کپی متن",
      copied: "کپی شد!",
      printPdf: "ذخیره / چاپ PDF",
      close: "بستن"
    }
  },
  en: {
    brandSub: "",
    previewBanner: "Preview mode (outside Tauri) — Sample data • 100% Offline",
    serviceActive: "Service Active",
    serviceStopped: "Service Stopped",
    serviceRate: "5s → 1s under load",
    simple: "Simple",
    expert: "IT / Debug",
    scanNow: "Quick Scan",
    scanning: "Scanning...",
    exportBtn: "Export / Copy",
    lastScan: "Last scan:",
    nav: {
      home: "Home",
      live: "Live Monitor & Logs",
      incidents: "Incidents & Timeline",
      hardware: "Hardware & Sensors",
      drivers: "Drivers & Updates",
      perf: "Performance & Network",
      settings: "Settings & Privacy"
    },
    categories: {
      all: "All",
      hardware: "Hardware",
      driver: "Driver",
      software: "Software",
      update: "Update",
      network: "Network",
      unknown: "Unknown"
    } as Record<Category | "all", string>,
    severity: {
      critical: "Critical",
      warning: "Warning",
      info: "Info"
    } as Record<Severity, string>,
    home: {
      latest: "Latest Recorded Incident",
      viewStory: "View Issues & Fix Guide",
      healthTitle: "System Health Score",
      healthSub: "",
      splitTitle: "Likely Root Cause Split",
      confidence: "Confidence",
      readOnlyNote: "CrashLens runs 100% offline and only applies safe repairs after your explicit click and approval.",
      quickTimeline: "Quick Unified Timeline",
      seeAll: "See all",
      noIncidents: "No critical incidents recorded.",
      metrics: {
        stability: "Stability & Crashes",
        hardware: "Hardware",
        drivers: "Drivers & Updates",
        performance: "Perf & Boot",
        network: "Network"
      }
    },
    incidents: {
      title: "Incidents & Unified Timeline",
      subtitle: "Auto-correlates Event Viewer, Minidumps, Flight Recorder, drivers, and Windows Updates",
      searchPlaceholder: "Search title, module, or stop code...",
      storyTitle: "What happened?",
      flightTitle: "60s Pre-Crash Black Box (Flight Recorder)",
      evidenceTitle: "Key Evidence",
      stepsTitle: "Step-by-Step Fix Guide (or use Auto-Fix above)",
      rawTitle: "Raw Technical Evidence & Dump Header (IT/Debug)",
      occurrence: "30-day count:",
      stepsDone: "done",
      noMatch: "No incidents match this filter.",
      noFlight: "No Flight Recorder telemetry samples were captured for this historical incident."
    },
    hardware: {
      title: "Hardware & Official Sensors",
      subtitle: "Official Windows APIs + NVML/AMD only (zero kernel drivers; AV & Anti-Cheat safe)",
      honestNote: "Transparency policy: Per-core CPU and motherboard temps are unavailable without a kernel driver on most PCs. CrashLens never fabricates readings.",
      smartTitle: "Storage SMART Health",
      eventsTitle: "Hardware Events (WHEA & Power)",
      healthy: "Healthy",
      watch: "Watch"
    },
    drivers: {
      title: "Drivers & Windows Updates",
      subtitle: "Flags faulting, unsigned, or incident-linked drivers",
      colDriver: "Driver / Module",
      colVersion: "Version",
      colDate: "Date",
      colStatus: "Status",
      colLink: "Link",
      linked: "Linked to crash",
      clean: "Signed & healthy",
      unsigned: "Unsigned",
      updatesTitle: "Recent Windows Updates"
    },
    perf: {
      title: "Performance & Boot",
      subtitle: "Boot phases, startup apps, adaptive Flight Recorder stats, and NIC/DNS events",
      bootTitle: "Last Boot Breakdown",
      totalBoot: "Total boot time:",
      seconds: "s",
      startupTitle: "Startup Apps",
      recorderTitle: "Adaptive Flight Recorder Rate (24h)",
      networkTitle: "Network & DNS Events",
      high: "High impact",
      low: "Low impact"
    },
    settings: {
      title: "Settings, Storage & Privacy",
      subtitle: "100% offline & local — zero telemetry leaves your PC.",
      retentionTitle: "Local History Retention (SQLite)",
      retentionDesc: "Hybrid time + disk cap (oldest records prune first when either cap hits).",
      maxDays: "Max retention days",
      maxMb: "Max disk size",
      days: "days",
      mb: "MB",
      notifTitle: "Smart System Tray Notifications",
      onCrash: "Alert immediately after crash or unexpected reboot",
      onTemp: "Proactive high-temperature warning",
      onSsd: "SSD / SMART health degradation warning",
      onRepeat: "Recurring crash alert (within 30 days)",
      tempThr: "GPU temp warning threshold",
      privacyTitle: "Privacy & Export",
      redactDefault: "Redact personal info by default in PDF & copied text",
      readOnlyBadge: "Service Mode: Read-Only monitor • Repairs run only on your click",
      clearBtn: "Clear Local History",
      cleared: "Local history cleared.",
      saved: "Settings saved."
    },
    exportModal: {
      title: "Export Incident Report",
      subtitle: "Ready to keep locally or share with support / repair technician",
      redact: "Redact personal info (username, hostname, IP, personal paths)",
      pdfTab: "PDF Preview (RTL/LTR)",
      textTab: "Copyable Text Summary",
      copy: "Copy Text",
      copied: "Copied!",
      printPdf: "Save / Print PDF",
      close: "Close"
    }
  }
};

export function pick(text: { fa: string; en: string }, lang: Language): string {
  return lang === "fa" ? text.fa : text.en;
}
