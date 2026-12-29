import type { Language } from "../types";

interface Props {
  busyId: string | null;
  lang: Language;
  onRun: (actionId: string) => void;
}

interface ToolItem {
  id: string;
  needsAdmin: boolean;
  titleFa: string;
  titleEn: string;
  descFa: string;
  descEn: string;
}

const TOOLS: ToolItem[] = [
  {
    id: "safe-maintenance",
    needsAdmin: true,
    titleFa: "نگهداری ایمن یک‌کلیکی",
    titleEn: "1-Click Safe Maintenance",
    descFa: "پاک‌سازی فایل‌های موقت، کش گرافیک، کش DNS و صف قدیمی WER (بدون دست‌کاری رجیستری).",
    descEn: "Cleans temp files, shader cache, DNS cache & stale WER queue (zero registry edits)."
  },
  {
    id: "create-restore-point",
    needsAdmin: true,
    titleFa: "ایجاد نقطه بازگشت (Restore Point)",
    titleEn: "Create System Restore Point",
    descFa: "قبل از تعمیرات عمیق یک نسخه بازگشت ایمن از ویندوز می‌سازد.",
    descEn: "Creates a safety checkpoint on C: before deep system repairs."
  },
  {
    id: "restart-explorer",
    needsAdmin: false,
    titleFa: "ری‌استارت File Explorer",
    titleEn: "Restart File Explorer",
    descFa: "رفع سریع فریز شدن نوار وظیفه، منوی استارت یا پنجره پوشه‌ها.",
    descEn: "Quickly restores frozen taskbar, Start menu, or folder windows."
  },
  {
    id: "clear-icon-cache",
    needsAdmin: false,
    titleFa: "ترمیم کش آیکن و Thumbnail",
    titleEn: "Repair Icon & Thumbnail Cache",
    descFa: "رفع آیکن‌های سفید یا پیش‌نمایش‌های خراب تصاویر و فایل‌ها.",
    descEn: "Fixes blank/corrupted icons and broken image thumbnails."
  },
  {
    id: "reset-store-cache",
    needsAdmin: false,
    titleFa: "بازنشانی Microsoft Store",
    titleEn: "Reset Microsoft Store Cache",
    descFa: "اجرای wsreset رسمی ویندوز برای رفع خطاهای فروشگاه.",
    descEn: "Runs Microsoft's official wsreset tool to repair Store cache."
  },
  {
    id: "repair-wu-cache",
    needsAdmin: true,
    titleFa: "ترمیم کش Windows Update",
    titleEn: "Repair Windows Update Cache",
    descFa: "تغییر نام ایمن SoftwareDistribution به .bak و راه‌اندازی مجدد سرویس‌های آپدیت.",
    descEn: "Safely renames SoftwareDistribution to .bak and restarts update services."
  },
  {
    id: "export-drivers",
    needsAdmin: true,
    titleFa: "بکاپ رسمی درایورها",
    titleEn: "Backup Installed Drivers",
    descFa: "ذخیره نسخه پشتیبان درایورهای سالم فعلی با pnputil در پوشه CrashLens.",
    descEn: "Exports current healthy driver packages via pnputil for safe rollback."
  },
  {
    id: "open-mdsched",
    needsAdmin: false,
    titleFa: "تست رسمی سلامت رم",
    titleEn: "Windows Memory Diagnostic",
    descFa: "باز کردن ابزار رسمی بررسی سخت‌افزاری رم (mdsched.exe).",
    descEn: "Launches Microsoft's built-in hardware RAM tester (mdsched.exe)."
  },
  {
    id: "open-recovery-settings",
    needsAdmin: false,
    titleFa: "راهنمای ورود به Safe Mode",
    titleEn: "Safe Mode Recovery Guide",
    descFa: "باز کردن بخش Recovery ویندوز بدون تغییر خطرناک در تنظیمات بوت.",
    descEn: "Opens Windows Recovery settings cleanly without editing boot config."
  }
];

export function SafeToolboxPanel({ busyId, lang, onRun }: Props) {
  return (
    <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <strong style={{ fontSize: 15 }}>
          {lang === "fa" ? "جعبه‌ابزار ترمیم‌های ایمن ویندوز" : "Safe Windows Repair Toolbox"}
        </strong>
        <span className="cl-pill cl-pill-ok">
          {lang === "fa" ? "ابزارهای رسمی مایکروسافت" : "Official Windows Tools"}
        </span>
      </div>
      <div className="cl-grid-3">
        {TOOLS.map((t) => (
          <div
            key={t.id}
            className="cl-card-sub"
            style={{
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
              gap: 10
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 6 }}>
                <strong style={{ fontSize: 13 }}>{lang === "fa" ? t.titleFa : t.titleEn}</strong>
                {t.needsAdmin && (
                  <span className="cl-pill cl-pill-warn" style={{ fontSize: 10.5 }}>
                    Allow
                  </span>
                )}
              </div>
              <div className="cl-small cl-muted">{lang === "fa" ? t.descFa : t.descEn}</div>
            </div>
            <button
              className="cl-btn cl-btn-ghost cl-btn-sm"
              disabled={busyId !== null}
              onClick={() => onRun(t.id)}
            >
              {busyId === t.id
                ? lang === "fa" ? "در حال اجرا..." : "Running..."
                : lang === "fa" ? "اجرا" : "Run"}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
