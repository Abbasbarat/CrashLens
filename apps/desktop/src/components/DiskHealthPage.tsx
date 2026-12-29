import { useState } from "react";
import { pick } from "../i18n/translations";
import type { DiskDetail, DiskHealthReport, Language, LargeFileEntry, Severity, ViewMode } from "../types";
import { IconDisk, IconScan, IconShield } from "./Icons";

interface Props {
  report: DiskHealthReport | null;
  scanning: boolean;
  smartLoading: boolean;
  fixing: boolean;
  error?: string;
  recyclingPath?: string | null;
  kp41Count30d: number;
  largeFiles: LargeFileEntry[];
  largeScanning: boolean;
  lang: Language;
  mode: ViewMode;
  onRefresh: () => void;
  onReadSmart: () => void;
  onRunDiskScan: (driveModel: string) => void;
  onCleanTemp: () => void;
  onScanLargeFiles: () => void;
  onRevealFile: (path: string) => void;
  onOpenCleanup: () => void;
  onRecycleFile: (path: string) => void;
}

function verdictPill(v: string): string {
  if (v === "good") return "cl-pill cl-pill-ok";
  if (v === "caution") return "cl-pill cl-pill-warn";
  if (v === "bad") return "cl-pill cl-pill-crit";
  return "cl-pill cl-pill-info";
}

function verdictColor(v: string): string {
  if (v === "good") return "var(--cl-ok)";
  if (v === "caution") return "var(--cl-warn)";
  if (v === "bad") return "var(--cl-crit)";
  return "var(--cl-info)";
}

function verdictLabel(v: string, lang: Language): string {
  if (lang === "fa") {
    if (v === "good") return "خوب (Good)";
    if (v === "caution") return "احتیاط (Caution)";
    if (v === "bad") return "بحرانی (Bad)";
    return "نیاز به Allow";
  }
  if (v === "good") return "Good";
  if (v === "caution") return "Caution";
  if (v === "bad") return "Bad";
  return "Locked (Allow)";
}

function tempColor(temp: number | null): string {
  if (temp === null || temp <= 0) return "var(--cl-muted)";
  if (temp >= 75) return "var(--cl-crit)";
  if (temp >= 65) return "var(--cl-warn)";
  if (temp >= 52) return "var(--cl-info)";
  return "var(--cl-ok)";
}

function sevPill(s: Severity): string {
  if (s === "critical") return "cl-pill cl-pill-crit";
  if (s === "warning") return "cl-pill cl-pill-warn";
  return "cl-pill cl-pill-ok";
}

function sevLabel(s: Severity, lang: Language): string {
  if (lang === "fa") {
    return s === "critical" ? "بحرانی" : s === "warning" ? "هشدار" : "سالم";
  }
  return s === "critical" ? "Critical" : s === "warning" ? "Warning" : "OK";
}

function fmtSize(gb: number | null): string {
  if (gb === null || gb === undefined) return "—";
  if (gb >= 1024) return `${(gb / 1024).toFixed(2)} TB`;
  return `${gb.toFixed(1)} GB`;
}

function maskSerial(serial: string, expert: boolean): string {
  const clean = serial.trim();
  if (!clean) return "—";
  if (expert) return clean;
  const tail = clean.replace(/\.+$/, "").slice(-6);
  return `••••••${tail}`;
}

function formatTime(ms: number, lang: Language): string {
  try {
    return new Intl.DateTimeFormat(lang === "fa" ? "fa-IR" : "en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    }).format(new Date(ms));
  } catch {
    return "";
  }
}

export function DiskHealthPage({
  report,
  scanning,
  smartLoading,
  fixing,
  error = "",
  recyclingPath = null,
  kp41Count30d,
  largeFiles,
  largeScanning,
  lang,
  mode,
  onRefresh,
  onReadSmart,
  onRunDiskScan,
  onCleanTemp,
  onScanLargeFiles,
  onRevealFile,
  onOpenCleanup,
  onRecycleFile
}: Props) {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [showLarge, setShowLarge] = useState(false);
  const drives = report?.drives ?? [];
  const partitions = report?.partitions ?? [];

  const active: DiskDetail | undefined =
    selectedId !== null ? drives.find((d) => d.device_id === selectedId) : undefined;
  const anyNeedsSmart =
    drives.some((d) => d.needs_admin_for_smart) || !!report?.used_cache;
  const highUsagePart = partitions.some((p) => p.used_pct >= 88);
  const cacheIsStale = !!report?.used_cache && Date.now() - report.checked_at_ms > 86_400_000;
  const numLocale = lang === "fa" ? "fa-IR" : "en-US";

  return (
    <>
      {/* Header */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "space-between",
          gap: 12,
          alignItems: "flex-end"
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: 18 }}>
            {lang === "fa"
              ? "سلامت دیسک‌ها و فضای ذخیره‌سازی"
              : "Disk Health & Storage Space"}
          </h2>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            className="cl-btn cl-btn-primary"
            disabled={smartLoading || scanning}
            onClick={onReadSmart}
          >
            <span className={smartLoading ? "cl-spin" : ""}>
              <IconShield />
            </span>
            <span>
              {smartLoading
                ? lang === "fa"
                  ? "در حال خواندن SMART..."
                  : "Reading SMART..."
                : anyNeedsSmart
                ? lang === "fa"
                  ? "خواندن کامل SMART (Allow)"
                  : "Read Full SMART (Allow)"
                : lang === "fa"
                ? "به‌روزرسانی SMART زنده"
                : "Refresh Live SMART"}
            </span>
          </button>
          <button
            className="cl-btn cl-btn-ghost"
            onClick={onOpenCleanup}
          >
            <span>{lang === "fa" ? "آزادسازی فضا" : "Free Space"}</span>
          </button>
          <button
            className="cl-btn cl-btn-ghost"
            disabled={scanning || smartLoading}
            onClick={onRefresh}
          >
            <span className={scanning ? "cl-spin" : ""}>
              <IconScan />
            </span>
            <span>{lang === "fa" ? "بررسی مجدد دیسک‌ها" : "Refresh Disks"}</span>
          </button>
        </div>
      </div>

      {/* Cached or locked honest notices */}
      {error && (
        <div className="cl-card-sub cl-small" style={{ borderColor: "var(--cl-crit-border)", color: "var(--cl-crit)", display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <span>{error}</span>
          <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={onRefresh}>
            {lang === "fa" ? "تلاش مجدد" : "Retry"}
          </button>
        </div>
      )}

      {report?.used_cache && (
        <div
          className="cl-card-sub cl-small"
          style={{
            borderColor: cacheIsStale ? "var(--cl-warn-border)" : "var(--cl-info-border)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 8
          }}
        >
          <span>
            {lang === "fa"
              ? `اطلاعات SMART از آخرین خواندن تاییدشده (${formatTime(report.checked_at_ms, lang)}) نمایش داده می‌شود؛ فضای پارتیشن‌ها کاملاً زنده است.`
              : `SMART counters are shown from the last elevated read (${formatTime(report.checked_at_ms, lang)}); partition space is live.`}
          </span>
          <span className={cacheIsStale ? "cl-pill cl-pill-warn" : "cl-pill cl-pill-info"}>
            {cacheIsStale
              ? lang === "fa" ? "کش قدیمی (>۲۴س)" : "Stale Cache (>24h)"
              : lang === "fa" ? "کش SMART" : "Cached SMART"}
          </span>
        </div>
      )}

      {!report && !scanning && !error && (
        <div className="cl-card cl-small cl-muted" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <span>{lang === "fa" ? "هنوز اطلاعات دیسک دریافت نشده است." : "Disk data has not been loaded yet."}</span>
          <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={onRefresh}>
            {lang === "fa" ? "دریافت وضعیت دیسک‌ها" : "Load Disk Status"}
          </button>
        </div>
      )}

      {!report && scanning && (
        <div className="cl-card cl-small cl-muted">
          {lang === "fa" ? "در حال شناسایی دیسک‌ها و پارتیشن‌ها..." : "Inspecting physical disks and partitions..."}
        </div>
      )}

      {report && drives.length === 0 && (
        <div className="cl-card cl-small cl-muted">
          {lang === "fa"
            ? "هیچ دیسک فیزیکی قابل خواندن گزارش نشد. روی «خواندن کامل SMART (Allow)» بزنید."
            : "No physical disks were returned. Try clicking Read Full SMART (Allow)."}
        </div>
      )}

      {/* Drive selector tabs (CrystalDiskInfo top bar) */}
      {drives.length > 0 && (
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          {drives.map((d) => {
            const selected = active?.device_id === d.device_id;
            return (
              <button
                key={`${d.device_id}-${d.model}`}
                className="cl-card cl-card-interactive"
                onClick={() => setSelectedId(selected ? null : d.device_id)}
                style={{
                  cursor: "pointer",
                  textAlign: "start",
                  fontFamily: "inherit",
                  color: "var(--cl-text)",
                  minWidth: 230,
                  padding: "12px 14px",
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                  borderColor: selected ? verdictColor(d.verdict) : "var(--cl-border)",
                  boxShadow: selected ? `0 0 0 1px ${verdictColor(d.verdict)}` : undefined
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                  <span style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, fontSize: 13 }}>
                    <IconDisk />
                    <span>Disk {d.device_id}</span>
                  </span>
                  <span className={verdictPill(d.verdict)}>{verdictLabel(d.verdict, lang)}</span>
                </div>
                <div style={{ fontSize: 12.5, fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: 250 }}>
                  {d.model}
                </div>
                <div className="cl-small cl-muted cl-tabular">
                  {d.size_gb.toFixed(1)} GB • {d.bus_type} •{" "}
                  {d.health_pct !== null ? `${d.health_pct}%` : "—"} •{" "}
                  {d.temp_c !== null ? `${d.temp_c.toFixed(0)}°C` : "—"}
                </div>
                <div className="cl-small cl-soft">
                  {selected
                    ? lang === "fa" ? "▲ بستن جزئیات" : "▲ Hide details"
                    : lang === "fa" ? "▼ برای نمایش جزئیات کلیک کنید" : "▼ Click to view details"}
                </div>
              </button>
            );
          })}
        </div>
      )}

      {/* Selected Drive Hero Panel */}
      {active && (
        <div
          className="cl-card"
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 16,
            borderColor:
              active.verdict === "bad"
                ? "var(--cl-crit-border)"
                : active.verdict === "caution"
                ? "var(--cl-warn-border)"
                : "var(--cl-border)"
          }}
        >
          <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 16, alignItems: "center" }}>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 14, alignItems: "center" }}>
              {/* Health Status Box */}
              <div
                className="cl-card-sub"
                style={{
                  minWidth: 138,
                  padding: "12px 16px",
                  textAlign: "center",
                  borderColor: verdictColor(active.verdict)
                }}
              >
                <div className="cl-small cl-muted">
                  {lang === "fa" ? "وضعیت سلامت" : "Health Status"}
                </div>
                <div
                  style={{
                    fontSize: 30,
                    fontWeight: 700,
                    lineHeight: 1.2,
                    color: verdictColor(active.verdict)
                  }}
                  className="cl-tabular"
                >
                  {active.health_pct !== null ? `${active.health_pct}%` : "—"}
                </div>
                <span className={verdictPill(active.verdict)} style={{ marginTop: 4 }}>
                  {verdictLabel(active.verdict, lang)}
                </span>
              </div>

              {/* Temperature Box */}
              <div
                className="cl-card-sub"
                style={{
                  minWidth: 120,
                  padding: "12px 16px",
                  textAlign: "center"
                }}
              >
                <div className="cl-small cl-muted">
                  {lang === "fa" ? "دمای فعلی" : "Temperature"}
                </div>
                <div
                  style={{
                    fontSize: 30,
                    fontWeight: 700,
                    lineHeight: 1.2,
                    color: tempColor(active.temp_c)
                  }}
                  className="cl-tabular"
                >
                  {active.temp_c !== null ? `${active.temp_c.toFixed(0)}°C` : "—"}
                </div>
                <div className="cl-small cl-soft" style={{ marginTop: 4 }}>
                  {active.temp_c === null
                    ? lang === "fa" ? "قفل (Allow)" : "Locked"
                    : report?.used_cache
                    ? lang === "fa" ? "کش‌شده" : "Cached"
                    : active.temp_c >= 75
                    ? lang === "fa" ? "داغ بحرانی" : "Critical"
                    : active.temp_c >= 65
                    ? lang === "fa" ? "گرم" : "Warm"
                    : lang === "fa" ? "عادی" : "Normal"}
                </div>
              </div>

              {/* Identity */}
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <div style={{ fontSize: 17, fontWeight: 700 }}>{active.model}</div>
                <div className="cl-small cl-muted">
                  {active.media_type} • {active.bus_type} • {active.size_gb.toFixed(1)} GB • FW:{" "}
                  <span className="cl-mono">{active.firmware || "—"}</span>
                </div>
                <div className="cl-small cl-soft cl-mono">
                  S/N: {maskSerial(active.serial, mode === "expert")}
                </div>
                {mode === "expert" && (
                  <div className="cl-small" style={{ color: "var(--cl-primary)" }}>
                    {active.source_note}
                  </div>
                )}
              </div>
            </div>

            {/* Maintenance Actions */}
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                className="cl-btn cl-btn-ghost"
                disabled={fixing}
                onClick={() => onRunDiskScan(active.model)}
              >
                {fixing
                  ? lang === "fa" ? "در حال بررسی..." : "Scanning..."
                  : lang === "fa" ? (
                      <>اسکن آنلاین درایو ویندوز (<bdi dir="ltr">C: chkdsk /scan</bdi>)</>
                    ) : (
                      "Online Scan C: (chkdsk /scan)"
                    )}
              </button>
              <button
                className={highUsagePart ? "cl-btn cl-btn-primary" : "cl-btn cl-btn-ghost"}
                disabled={fixing}
                onClick={onCleanTemp}
              >
                {lang === "fa" ? "پاک‌سازی فایل‌های موقت ایمن" : "Clean Safe Temp Files"}
              </button>
            </div>
          </div>

          {active.needs_admin_for_smart && (
            <div
              className="cl-card-sub"
              style={{
                borderColor: "var(--cl-warn-border)",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: 10
              }}
            >
              <span className="cl-small">
                {lang === "fa"
                  ? "ویندوز برای خواندن دما، درصد سلامت واقعی، میزان نوشتن (TBW) و ساعت کارکرد SSD نیاز به یک‌بار تأیید ادمین (Allow) دارد. هیچ عددی حدس زده نمی‌شود."
                  : "Windows requires one Allow (Admin) prompt to read real SSD health %, temperature, TBW, and power-on hours. No values are guessed."}
              </span>
              <button
                className="cl-btn cl-btn-primary cl-btn-sm"
                disabled={smartLoading}
                onClick={onReadSmart}
              >
                {lang === "fa" ? "خواندن کامل SMART (Allow)" : "Read Full SMART (Allow)"}
              </button>
            </div>
          )}

          {/* CrystalDiskInfo Specs Grid */}
          <div className="cl-grid-4">
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">{lang === "fa" ? "کل خواندن (Host Reads)" : "Total Host Reads"}</div>
              <div style={{ fontWeight: 700, fontSize: 16 }} className="cl-tabular">
                {fmtSize(active.total_reads_gb)}
              </div>
            </div>
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">{lang === "fa" ? "کل نوشتن (Host Writes)" : "Total Host Writes"}</div>
              <div style={{ fontWeight: 700, fontSize: 16 }} className="cl-tabular">
                {fmtSize(active.total_writes_gb)}
              </div>
            </div>
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">{lang === "fa" ? "ساعت کارکرد (Power-On)" : "Power-On Hours"}</div>
              <div style={{ fontWeight: 700, fontSize: 16 }} className="cl-tabular">
                {active.power_on_hours !== null
                  ? lang === "fa"
                    ? `${active.power_on_hours.toLocaleString(numLocale)} ساعت`
                    : `${active.power_on_hours.toLocaleString(numLocale)} h`
                  : "—"}
              </div>
            </div>
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">{lang === "fa" ? "دفعات روشن شدن" : "Power Cycles"}</div>
              <div style={{ fontWeight: 700, fontSize: 16 }} className="cl-tabular">
                {active.power_cycles !== null ? active.power_cycles.toLocaleString(numLocale) : "—"}
              </div>
            </div>
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">
                {lang === "fa" ? "خاموشی ناگهانی (Unsafe Shutdowns)" : "Unsafe Shutdowns"}
              </div>
              <div style={{ fontWeight: 700, fontSize: 16 }} className="cl-tabular">
                {active.unsafe_shutdowns !== null ? active.unsafe_shutdowns.toLocaleString(numLocale) : "—"}
              </div>
              {kp41Count30d > 0 && (
                <div className="cl-small cl-soft">
                  {lang === "fa"
                    ? `۳۰ روز اخیر (KP41): ${kp41Count30d}`
                    : `Last 30d KP41: ${kp41Count30d}`}
                </div>
              )}
            </div>
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">{lang === "fa" ? "فضای یدک (Available Spare)" : "Available Spare"}</div>
              <div style={{ fontWeight: 700, fontSize: 16 }} className="cl-tabular">
                {active.available_spare_pct !== null
                  ? `${active.available_spare_pct}%${active.spare_threshold_pct !== null ? ` / ${active.spare_threshold_pct}%` : ""}`
                  : "—"}
              </div>
            </div>
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">{lang === "fa" ? "خطاهای داده (Media Errors)" : "Media Errors"}</div>
              <div
                style={{
                  fontWeight: 700,
                  fontSize: 16,
                  color:
                    active.media_errors === null
                      ? "var(--cl-text)"
                      : active.media_errors > 10
                      ? "var(--cl-crit)"
                      : active.media_errors > 0
                      ? "var(--cl-warn)"
                      : "var(--cl-ok)"
                }}
                className="cl-tabular"
              >
                {active.media_errors !== null ? active.media_errors : "—"}
              </div>
            </div>
            <div className="cl-card-sub">
              <div className="cl-small cl-muted">{lang === "fa" ? "تعداد گزارش خطا (Error Log)" : "Error Log Entries"}</div>
              <div style={{ fontWeight: 700, fontSize: 16 }} className="cl-tabular">
                {active.error_log_entries !== null ? active.error_log_entries : "—"}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Partitions / Space Usage (shown after user clicks a disk) */}
      {active && partitions.length > 0 && (
        <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <strong style={{ fontSize: 14 }}>
              {lang === "fa" ? "فضای پارتیشن‌ها و درایوها (زنده)" : "Partitions & Free Space (Live)"}
            </strong>
            {highUsagePart && (
              <button className="cl-btn cl-btn-primary cl-btn-sm" disabled={fixing} onClick={onCleanTemp}>
                {lang === "fa" ? "پاک‌سازی فایل‌های موقت ایمن" : "Clean Safe Temp Files"}
              </button>
            )}
          </div>
          <div className="cl-grid-2">
            {partitions.map((p) => {
              const barColor =
                p.used_pct >= 95
                  ? "var(--cl-crit)"
                  : p.used_pct >= 88
                  ? "var(--cl-warn)"
                  : "var(--cl-ok)";
              return (
                <div key={p.letter} className="cl-card-sub" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <strong style={{ fontSize: 15 }}>{p.letter}</strong>
                      <span className="cl-small cl-muted">
                        {p.label || (lang === "fa" ? "درایو محلی" : "Local Disk")} ({p.file_system})
                      </span>
                    </div>
                    <span className={sevPill(p.status)}>{p.used_pct.toFixed(1)}%</span>
                  </div>
                  <div className="cl-bar-track">
                    <div
                      style={{
                        width: `${Math.min(100, Math.max(2, p.used_pct))}%`,
                        background: barColor,
                        borderRadius: 999
                      }}
                    />
                  </div>
                  <div className="cl-small cl-muted" style={{ display: "flex", justifyContent: "space-between" }}>
                    <span className="cl-tabular">
                      {lang === "fa"
                        ? `آزاد: ${p.free_gb.toFixed(1)} GB`
                        : `Free: ${p.free_gb.toFixed(1)} GB`}
                    </span>
                    <span className="cl-tabular">
                      {lang === "fa"
                        ? `کل: ${p.total_gb.toFixed(1)} GB`
                        : `Total: ${p.total_gb.toFixed(1)} GB`}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* SMART Attributes Table */}
      {active && active.attributes.length > 0 && (
        <div className="cl-card cl-table-card">
          <div className="cl-table-head">
            <strong style={{ fontSize: 14 }}>
              {lang === "fa" ? "جدول شاخص‌های SMART دیسک" : "SMART Health Attributes"}
            </strong>
            <span className="cl-pill cl-pill-info cl-tabular">{active.attributes.length}</span>
          </div>
          <div className="cl-table-wrap">
          <table className="cl-table">
            <thead>
              <tr>
                <th>{lang === "fa" ? "شناسه" : "ID"}</th>
                <th>{lang === "fa" ? "نام شاخص" : "Attribute"}</th>
                <th>{lang === "fa" ? "مقدار" : "Value"}</th>
                {mode === "expert" && <th>{lang === "fa" ? "مقدار خام" : "Raw"}</th>}
                <th>{lang === "fa" ? "وضعیت" : "Status"}</th>
              </tr>
            </thead>
            <tbody>
              {active.attributes.map((a) => (
                <tr key={a.id_hex}>
                  <td className="cl-mono">{a.id_hex}</td>
                  <td>{pick(a.name, lang)}</td>
                  <td className="cl-tabular" style={{ fontWeight: 600 }}>
                    {a.value_display}
                  </td>
                  {mode === "expert" && (
                    <td className="cl-mono cl-soft">{a.raw_value.toLocaleString()}</td>
                  )}
                  <td>
                    <span className={sevPill(a.status)}>{sevLabel(a.status, lang)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </div>
      )}

      {/* Read-only Large Files Analyzer (shown on demand after selecting a disk) */}
      {active && (
        <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
            <strong style={{ fontSize: 14 }}>
              {lang === "fa" ? "فایل‌های بزرگ بالای ۳۰۰ مگابایت (فقط‌خواندنی)" : "Large User Files > 300 MB (Read-Only)"}
            </strong>
            <button
              className="cl-btn cl-btn-ghost cl-btn-sm"
              disabled={largeScanning}
              onClick={() => {
                setShowLarge(true);
                onScanLargeFiles();
              }}
            >
              {largeScanning
                ? lang === "fa" ? "در حال بررسی..." : "Scanning..."
                : lang === "fa" ? "یافتن فایل‌های بزرگ" : "Scan Large Files"}
            </button>
          </div>
          {showLarge && (
            largeFiles.length === 0 ? (
              <div className="cl-small cl-muted">
                {largeScanning
                  ? lang === "fa" ? "در حال جستجو در Downloads، Desktop، Videos و Documents..." : "Scanning user folders..."
                  : lang === "fa" ? "فایل بالای ۳۰۰ مگابایت در پوشه‌های کاربری پیدا نشد." : "No files over 300 MB found."}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {largeFiles.map((f) => (
                  <div key={f.path} className="cl-card-sub" style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                    <div style={{ minWidth: 160, flex: 1 }}>
                      <div style={{ fontWeight: 600, fontSize: 12.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {f.name}
                      </div>
                      <div className="cl-small cl-soft">{f.folder_label}</div>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                      <strong className="cl-tabular cl-small">{f.size_mb >= 1024 ? `${(f.size_mb / 1024).toFixed(2)} GB` : `${f.size_mb.toFixed(0)} MB`}</strong>
                      <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={() => onRevealFile(f.path)}>
                        {lang === "fa" ? "باز کردن پوشه" : "Show"}
                      </button>
                      <button
                        className="cl-btn cl-btn-danger-ghost cl-btn-sm"
                        disabled={recyclingPath !== null}
                        onClick={() => onRecycleFile(f.path)}
                      >
                        {recyclingPath === f.path ? "..." : lang === "fa" ? "سطل زباله" : "Recycle"}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )
          )}
        </div>
      )}
    </>
  );
}
