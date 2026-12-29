import { useEffect, useId, useMemo, useState } from "react";
import { pick } from "../i18n/translations";
import type { CleanupScanReport, Language, RamScanReport } from "../types";
import { ModalFrame } from "./ModalFrame";

interface Props {
  initialTab: "ram" | "disk";
  ramReport: RamScanReport | null;
  cleanupReport: CleanupScanReport | null;
  ramLoading: boolean;
  diskLoading: boolean;
  busy: boolean;
  recyclingPath?: string | null;
  lang: Language;
  onScanRam: () => void;
  onScanDisk: () => void;
  onCloseApps: (pids: number[]) => void;
  onRunCleanup: (ids: string[]) => void;
  onOpenTaskMgr: () => void;
  onRevealFile: (path: string) => void;
  onRecycleFile: (path: string) => void;
  onClose: () => void;
}

function fmtMb(mb: number): string {
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(0)} MB`;
}

export function SpaceRamModal({
  initialTab,
  ramReport,
  cleanupReport,
  ramLoading,
  diskLoading,
  busy,
  recyclingPath = null,
  lang,
  onScanRam,
  onScanDisk,
  onCloseApps,
  onRunCleanup,
  onOpenTaskMgr,
  onRevealFile,
  onRecycleFile,
  onClose
}: Props) {
  const titleId = useId();
  const [tab, setTab] = useState<"ram" | "disk">(initialTab);
  const [selectedPids, setSelectedPids] = useState<Record<number, boolean>>({});
  const [selectedCats, setSelectedCats] = useState<Record<string, boolean>>({});
  const [showProtected, setShowProtected] = useState(false);

  useEffect(() => {
    if (ramReport) {
      const alive = new Set(ramReport.candidates.filter((c) => !c.is_protected).map((c) => c.pid));
      setSelectedPids((prev) => {
        const next: Record<number, boolean> = {};
        for (const k of Object.keys(prev)) {
          const id = Number(k);
          if (prev[id] && alive.has(id)) next[id] = true;
        }
        return next;
      });
    }
  }, [ramReport]);

  useEffect(() => {
    if (cleanupReport) {
      const defaults: Record<string, boolean> = {};
      for (const c of cleanupReport.categories) {
        if (c.default_selected && c.size_mb > 0) defaults[c.id] = true;
      }
      setSelectedCats(defaults);
    }
  }, [cleanupReport]);

  const userCandidates = useMemo(
    () => (ramReport?.candidates ?? []).filter((c) => !c.is_protected),
    [ramReport]
  );
  const protectedCandidates = useMemo(
    () => (ramReport?.candidates ?? []).filter((c) => c.is_protected),
    [ramReport]
  );

  const chosenPids = useMemo(
    () => userCandidates.filter((c) => selectedPids[c.pid]).map((c) => c.pid),
    [userCandidates, selectedPids]
  );
  const chosenRamMb = useMemo(
    () => userCandidates.filter((c) => selectedPids[c.pid]).reduce((a, b) => a + b.ram_mb, 0),
    [userCandidates, selectedPids]
  );

  const chosenCatIds = useMemo(
    () => (cleanupReport?.categories ?? []).filter((c) => selectedCats[c.id]).map((c) => c.id),
    [cleanupReport, selectedCats]
  );
  const chosenDiskMb = useMemo(
    () => (cleanupReport?.categories ?? []).filter((c) => selectedCats[c.id]).reduce((a, b) => a + b.size_mb, 0),
    [cleanupReport, selectedCats]
  );

  const ramLevel =
    (ramReport?.used_pct ?? 0) >= 95 ? "crit" : (ramReport?.used_pct ?? 0) >= 88 ? "warn" : "ok";

  return (
    <ModalFrame titleId={titleId} onClose={onClose} dismissDisabled={busy} style={{ maxWidth: 740, maxHeight: "88vh", overflowY: "auto" }}>
        {/* Header */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <h3 id={titleId} style={{ margin: 0, fontSize: 16.5 }}>
              {lang === "fa" ? "آزادسازی رم و فضای دیسک" : "RAM & Disk Space Relief"}
            </h3>
            <div className="cl-seg">
              <button
                className={tab === "ram" ? "active" : ""}
                onClick={() => {
                  setTab("ram");
                  if (!ramReport && !ramLoading) onScanRam();
                }}
              >
                {lang === "fa" ? "آزادسازی رم (RAM)" : "Free RAM"}
              </button>
              <button
                className={tab === "disk" ? "active" : ""}
                onClick={() => {
                  setTab("disk");
                  if (!cleanupReport && !diskLoading) onScanDisk();
                }}
              >
                {lang === "fa" ? "آزادسازی دیسک" : "Free Disk Space"}
              </button>
            </div>
          </div>
          <button className="cl-btn cl-btn-ghost" onClick={onClose}>
            {lang === "fa" ? "بستن" : "Close"}
          </button>
        </div>

        {/* TAB 1: RAM RELIEF */}
        {tab === "ram" && (
          <>
            <div
              className="cl-card-sub"
              style={{
                display: "flex",
                flexWrap: "wrap",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 10,
                borderColor:
                  ramLevel === "crit"
                    ? "var(--cl-crit-border)"
                    : ramLevel === "warn"
                    ? "var(--cl-warn-border)"
                    : "var(--cl-border)"
              }}
            >
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <strong style={{ fontSize: 15 }} className="cl-tabular">
                    {ramReport
                      ? `${ramReport.used_pct.toFixed(0)}% (${ramReport.used_gb} / ${ramReport.total_gb} GB)`
                      : "..."}
                  </strong>
                  {ramLevel === "crit" && (
                    <span className="cl-pill cl-pill-crit">
                      {lang === "fa" ? "رم بحرانی (≥ ۹۵٪)" : "Critical RAM (≥ 95%)"}
                    </span>
                  )}
                  {ramLevel === "warn" && (
                    <span className="cl-pill cl-pill-warn">
                      {lang === "fa" ? "رم پر (≥ ۸۸٪)" : "High RAM (≥ 88%)"}
                    </span>
                  )}
                </div>
                <div className="cl-small cl-muted" style={{ marginTop: 4 }}>
                  {lang === "fa"
                    ? "خودت در Task Manager ببندی یا این پایین برنامه‌های غیرضروری را تیک بزنی تا من ببندم و گزارش آزادی رم را بدهم؟"
                    : "Close apps yourself in Task Manager, or check unneeded apps below and let me close them safely?"}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={onOpenTaskMgr}>
                  {lang === "fa" ? "خودم ببندم (Task Manager)" : "Open Task Manager"}
                </button>
                <button className="cl-btn cl-btn-ghost cl-btn-sm" disabled={ramLoading} onClick={onScanRam}>
                  {ramLoading ? (lang === "fa" ? "در حال اسکن..." : "Scanning...") : (lang === "fa" ? "اسکن مجدد" : "Rescan")}
                </button>
              </div>
            </div>

            {ramLoading && !ramReport ? (
              <div className="cl-small cl-muted">{lang === "fa" ? "در حال بررسی برنامه‌های پرمصرف رم..." : "Scanning RAM consumers..."}</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div className="cl-small cl-soft">
                  {lang === "fa"
                    ? "برنامه‌های کاربری قابل بستن (فرآیندهای حیاتی ویندوز قفل شده‌اند):"
                    : "Safe user apps you can close (critical Windows processes stay locked):"}
                </div>
                {userCandidates.map((p) => {
                  const checked = !!selectedPids[p.pid];
                  return (
                    <label
                      key={p.pid}
                      className="cl-card-sub"
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 10,
                        cursor: "pointer",
                        borderColor: checked ? "var(--cl-primary)" : "var(--cl-border)"
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => setSelectedPids({ ...selectedPids, [p.pid]: e.target.checked })}
                        />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 600, fontSize: 13 }}>
                            {p.name} <span className="cl-mono cl-small cl-soft">#{p.pid}</span>
                          </div>
                          <div className="cl-small cl-soft">{pick(p.category, lang)}</div>
                        </div>
                      </div>
                      <strong className="cl-tabular" style={{ color: p.ram_mb >= 500 ? "var(--cl-warn)" : "var(--cl-text)" }}>
                        {fmtMb(p.ram_mb)}
                      </strong>
                    </label>
                  );
                })}

                {protectedCandidates.length > 0 && (
                  <button
                    className="cl-link-btn cl-small"
                    style={{ alignSelf: "flex-start", marginTop: 4 }}
                    onClick={() => setShowProtected((v) => !v)}
                  >
                    {showProtected
                      ? lang === "fa" ? "مخفی کردن فرآیندهای محافظت‌شده ویندوز" : "Hide protected system processes"
                      : lang === "fa"
                      ? `نمایش ${protectedCandidates.length} فرآیند محافظت‌شده ویندوز (غیرقابل بستن)`
                      : `Show ${protectedCandidates.length} protected system process(es)`}
                  </button>
                )}
                {showProtected &&
                  protectedCandidates.map((p) => (
                    <div
                      key={p.pid}
                      className="cl-card-sub"
                      style={{ display: "flex", justifyContent: "space-between", opacity: 0.6 }}
                    >
                      <span className="cl-small">
                        🔒 {p.name} <span className="cl-mono cl-soft">#{p.pid}</span>
                      </span>
                      <span className="cl-tabular cl-small">{fmtMb(p.ram_mb)}</span>
                    </div>
                  ))}
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap", paddingTop: 6 }}>
              <span className="cl-small cl-muted cl-tabular">
                {chosenPids.length > 0
                  ? lang === "fa"
                    ? `${chosenPids.length} برنامه انتخاب شده (~${fmtMb(chosenRamMb)})`
                    : `${chosenPids.length} selected (~${fmtMb(chosenRamMb)})`
                  : lang === "fa" ? "برنامه‌هایی که نیاز ندارید را تیک بزنید." : "Select unneeded apps to close."}
              </span>
              <button
                className="cl-btn cl-btn-primary"
                disabled={busy || chosenPids.length === 0}
                onClick={() => onCloseApps(chosenPids)}
              >
                {busy
                  ? lang === "fa" ? "در حال بستن..." : "Closing..."
                  : lang === "fa" ? `بستن انتخاب‌شده‌ها (~${fmtMb(chosenRamMb)})` : `Close Selected (~${fmtMb(chosenRamMb)})`}
              </button>
            </div>
          </>
        )}

        {/* TAB 2: DISK CLEANUP & LARGE FILES */}
        {tab === "disk" && (
          <>
            <div className="cl-card-sub" style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
              <div>
                <strong style={{ fontSize: 14 }}>
                  {cleanupReport
                    ? lang === "fa"
                      ? `فضای قابل آزادسازی شناسایی‌شده: ${fmtMb(cleanupReport.total_mb)}`
                      : `Reclaimable space found: ${fmtMb(cleanupReport.total_mb)}`
                    : lang === "fa" ? "در حال اسکن فایل‌های موقت و کش‌ها..." : "Scanning safe temp & cache folders..."}
                </strong>
                <div className="cl-small cl-muted">
                  {lang === "fa"
                    ? "فقط موارد تیک‌خورده پاک می‌شوند — رمزها، کوکی‌ها و فایل‌های شخصی کاملاً دست‌نخورده می‌مانند."
                    : "Only checked items are removed — passwords, cookies & personal files stay untouched."}
                </div>
              </div>
              <button className="cl-btn cl-btn-ghost cl-btn-sm" disabled={diskLoading} onClick={onScanDisk}>
                {diskLoading ? (lang === "fa" ? "در حال اسکن..." : "Scanning...") : (lang === "fa" ? "اسکن مجدد" : "Rescan")}
              </button>
            </div>

            {diskLoading && !cleanupReport ? (
              <div className="cl-small cl-muted">{lang === "fa" ? "در حال محاسبه حجم واقعی پوشه‌های موقت..." : "Calculating real folder sizes..."}</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {(cleanupReport?.categories ?? []).map((c) => {
                  const checked = !!selectedCats[c.id];
                  return (
                    <label
                      key={c.id}
                      className="cl-card-sub"
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 10,
                        cursor: "pointer",
                        borderColor: checked ? "var(--cl-primary)" : "var(--cl-border)"
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "flex-start", gap: 10, minWidth: 0 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => setSelectedCats({ ...selectedCats, [c.id]: e.target.checked })}
                        />
                        <div>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <strong style={{ fontSize: 13 }}>{pick(c.title, lang)}</strong>
                            {c.needs_admin && (
                              <span className="cl-pill cl-pill-warn" style={{ fontSize: 11.5, padding: "1px 7px" }}>
                                {lang === "fa" ? "ادمین" : "Admin"}
                              </span>
                            )}
                          </div>
                          <div className="cl-small cl-soft">
                            {pick(c.description, lang)} • {c.file_count} {lang === "fa" ? "فایل" : "files"}
                          </div>
                        </div>
                      </div>
                      <strong className="cl-tabular">{fmtMb(c.size_mb)}</strong>
                    </label>
                  );
                })}
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap", paddingTop: 4 }}>
              <span className="cl-small cl-muted cl-tabular">
                {chosenCatIds.length > 0
                  ? lang === "fa"
                    ? `انتخاب‌شده: ${fmtMb(chosenDiskMb)}`
                    : `Selected: ${fmtMb(chosenDiskMb)}`
                  : lang === "fa" ? "موارد دلخواه را انتخاب کنید." : "Check categories to clean."}
              </span>
              <button
                className="cl-btn cl-btn-primary"
                disabled={busy || chosenCatIds.length === 0}
                onClick={() => onRunCleanup(chosenCatIds)}
              >
                {busy
                  ? lang === "fa" ? "در حال پاک‌سازی..." : "Cleaning..."
                  : lang === "fa" ? `پاک‌سازی موارد انتخاب‌شده (~${fmtMb(chosenDiskMb)})` : `Clean Selected (~${fmtMb(chosenDiskMb)})`}
              </button>
            </div>

            {/* Large User Files (recoverable Recycle Bin move!) */}
            {cleanupReport && cleanupReport.large_files.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 6, borderTop: "1px solid var(--cl-border)", paddingTop: 10 }}>
                <strong style={{ fontSize: 13.5 }}>
                  {lang === "fa"
                    ? "فایل‌های بزرگ شخصی بالای ۳۰۰ مگابایت (ارسال امن به سطل زباله)"
                    : "Large User Files > 300 MB (Safe Move to Recycle Bin)"}
                </strong>
                {cleanupReport.large_files.map((f) => (
                  <div key={f.path} className="cl-card-sub" style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                    <div style={{ minWidth: 160, flex: 1 }}>
                      <div style={{ fontWeight: 600, fontSize: 12.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {f.name}
                      </div>
                      <div className="cl-small cl-soft">{f.folder_label}</div>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                      <strong className="cl-tabular cl-small">{fmtMb(f.size_mb)}</strong>
                      <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={() => onRevealFile(f.path)}>
                        {lang === "fa" ? "پوشه" : "Open"}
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
            )}
          </>
        )}
    </ModalFrame>
  );
}
