import { useId, useMemo, useState } from "react";
import { pick } from "../i18n/translations";
import type { Incident, Language, LearnedSolution } from "../types";
import { ModalFrame } from "./ModalFrame";

interface Props {
  incident: Incident;
  targetKey: string;
  learned: LearnedSolution | undefined;
  isAdmin: boolean;
  fixing: boolean;
  lang: Language;
  onRunAutoFix: () => void;
  onCreateRestorePoint: () => void;
  onVerifyState: (inc: Incident) => Promise<{ ok: boolean; message: string }>;
  onCompleteGuided: (stepsDone: string[], note: string, resolved: boolean, usedLearned: boolean) => void;
  onSaveLearned: (sol: LearnedSolution, markResolved: boolean) => void;
  onDeleteLearned: (targetKey: string) => void;
  onClose: () => void;
}

export function hasKnownAutoFix(inc: Incident): boolean {
  if (inc.category === "network" || inc.rule_id === "WIN-TEMP-CLEAN") return true;
  if (inc.rule_id.startsWith("WIN-SCM-")) return true;
  if (inc.rule_id.startsWith("WIN-WER-")) return true;
  if (inc.category === "software" && inc.suspect_module?.toLowerCase().endsWith(".exe")) return true;
  if (
    inc.rule_id.includes("LKE-141") ||
    inc.rule_id.includes("LKE-117") ||
    inc.rule_id.includes("0116") ||
    inc.category === "driver" ||
    inc.rule_id.includes("DISK") ||
    inc.rule_id.includes("0154")
  ) {
    return true;
  }
  return false;
}

function previewAutoSteps(inc: Incident, lang: Language): string[] {
  const app = inc.suspect_module;
  if (inc.rule_id === "WIN-TEMP-CLEAN") {
    return lang === "fa"
      ? ["پاک‌سازی فایل‌های موقت قدیمی (%TEMP%)", "پاک‌سازی ایمن کش شیدر گرافیک (DXCache)"]
      : ["Clean stale temporary files (%TEMP%)", "Clear safe GPU shader cache (DXCache)"];
  }
  if (inc.category === "network") {
    return lang === "fa"
      ? ["پاک‌سازی کش DNS ویندوز", "ثبت مجدد DNS و بازنشانی لایه Winsock (با Allow)"]
      : ["Flush Windows DNS cache", "Re-register DNS & reset Winsock (with Allow)"];
  }
  if (inc.rule_id.startsWith("WIN-WER-")) {
    return lang === "fa"
      ? ["پاک‌سازی گزارش‌های قدیمی صف WER", "بررسی سریع سلامت تصویر ویندوز (DISM)"]
      : ["Clean stale WER ReportQueue entries", "Check Windows image health (DISM)"];
  }
  if (inc.category === "software" && app) {
    return lang === "fa"
      ? [
          `پاک‌سازی فایل‌های CrashDump قدیمی ${app}`,
          "پاک‌سازی فایل‌های موقت قدیمی (%TEMP%)",
          "بررسی سریع فایل‌های سیستمی (SFC Verify)"
        ]
      : [
          `Clear stale crash dumps for ${app}`,
          "Clean stale temporary files (%TEMP%)",
          "Verify OS file integrity (SFC Verify)"
        ];
  }
  if (inc.rule_id.includes("DISK") || inc.rule_id.includes("0154")) {
    return lang === "fa"
      ? ["اجرای اسکن آنلاین سلامت NTFS روی درایو C: (chkdsk /scan)"]
      : ["Run online NTFS health scan on C: (chkdsk /scan)"];
  }
  if (inc.category === "driver" || inc.rule_id.includes("LKE-141") || inc.rule_id.includes("0116")) {
    return lang === "fa"
      ? [
          "پاک‌سازی کش شیدر گرافیک (DirectX / DXCache)",
          "اسکن مجدد درایورها و سخت‌افزار (PnP)",
          "بررسی سلامت تصویر ویندوز (DISM)"
        ]
      : [
          "Clear GPU shader caches (DirectX / DXCache)",
          "Re-scan PnP hardware & drivers",
          "Check Windows image health (DISM)"
        ];
  }
  return lang === "fa"
    ? ["پاک‌سازی فایل‌های موقت و بررسی عمومی سلامت ویندوز (DISM / SFC)"]
    : ["Clean temp files & run generic OS health check (DISM / SFC)"];
}

export function RepairAssistantModal({
  incident,
  targetKey,
  learned,
  isAdmin,
  fixing,
  lang,
  onRunAutoFix,
  onCreateRestorePoint,
  onVerifyState,
  onCompleteGuided,
  onSaveLearned,
  onDeleteLearned,
  onClose
}: Props) {
  const known = hasKnownAutoFix(incident);
  const initialView: "choose" | "guided" | "learn" = known || learned ? "choose" : "learn";
  const [view, setView] = useState<"choose" | "guided" | "learn">(initialView);

  const guidedSteps = useMemo(() => {
    if (learned && learned.steps.length > 0) return learned.steps;
    if (incident.fix_steps.length > 0) return incident.fix_steps.map((s) => pick(s, lang));
    return previewAutoSteps(incident, lang);
  }, [learned, incident, lang]);

  const [checked, setChecked] = useState<Record<number, boolean>>({});
  const [guidedNote, setGuidedNote] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [userContext, setUserContext] = useState(learned?.user_context ?? "");
  const [solutionText, setSolutionText] = useState(
    learned?.steps.join("\n") || learned?.solution_text || ""
  );

  const doneCount = Object.values(checked).filter(Boolean).length;
  const pct = guidedSteps.length > 0 ? Math.round((doneCount / guidedSteps.length) * 100) : 0;

  const handleSave = (markResolved: boolean) => {
    const rawLines = solutionText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (rawLines.length === 0 && !userContext.trim()) return;
    onSaveLearned(
      {
        target_key: targetKey,
        problem_title: pick(incident.title, lang),
        user_context: userContext.trim(),
        solution_text: rawLines.join(" • ") || userContext.trim(),
        steps: rawLines.length > 0 ? rawLines : [userContext.trim()],
        times_used: learned ? learned.times_used : 1,
        saved_at_ms: Date.now()
      },
      markResolved
    );
  };

  const titleId = useId();
  const [submitting, setSubmitting] = useState(false);

  return (
    <ModalFrame titleId={titleId} onClose={onClose} dismissDisabled={fixing || submitting} style={{ maxWidth: 660 }}>
        {/* Header */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0, flex: 1 }}>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {learned ? (
                <span className="cl-pill cl-pill-teal">
                  {lang === "fa"
                    ? `آموخته‌شده از شما (${learned.times_used}×)`
                    : `Learned from you (${learned.times_used}×)`}
                </span>
              ) : known ? (
                <span className="cl-pill cl-pill-ok">
                  {lang === "fa" ? "من می‌توانم این مشکل را حل کنم" : "I can fix this"}
                </span>
              ) : (
                <span className="cl-pill cl-pill-warn">
                  {lang === "fa" ? "راه‌حل خودکار مشخصی ندارم" : "No automatic fix yet"}
                </span>
              )}
              {isAdmin && (
                <span className="cl-pill cl-pill-info">
                  {lang === "fa" ? "ادمین فعال" : "Admin Ready"}
                </span>
              )}
            </div>
            <h3 id={titleId} style={{ margin: 0, fontSize: 16.5 }}>{pick(incident.title, lang)}</h3>
            <div className="cl-small cl-muted">{pick(incident.short_reason, lang)}</div>
          </div>
          <button className="cl-btn cl-btn-ghost" disabled={fixing || submitting} onClick={onClose}>
            {lang === "fa" ? "بستن" : "Close"}
          </button>
        </div>

        {/* VIEW 1: TWO PATHS */}
        {view === "choose" && (
          <>
            {learned && (
              <div className="cl-card-sub" style={{ borderColor: "var(--cl-primary-border)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                  <strong className="cl-small" style={{ color: "var(--cl-primary)" }}>
                    {lang === "fa"
                      ? "قبلاً راه‌حل این مشکل را به من یاد داده‌ای!"
                      : "You previously taught me how to solve this!"}
                  </strong>
                  <button
                    className="cl-link-btn cl-small"
                    style={{ color: "var(--cl-crit)" }}
                    onClick={() => onDeleteLearned(targetKey)}
                  >
                    {lang === "fa" ? "حذف راه‌حل ذخیره‌شده" : "Delete"}
                  </button>
                </div>
                {learned.user_context && (
                  <div className="cl-small cl-muted" style={{ marginTop: 4 }}>
                    {learned.user_context}
                  </div>
                )}
              </div>
            )}

            <div className="cl-grid-2">
              {/* Path 1: Auto-Fix with Admin */}
              <div
                className="cl-card-sub"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  gap: 12,
                  borderColor: known ? "rgba(52,211,153,0.35)" : "var(--cl-border)"
                }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <span className="cl-pill cl-pill-ok" style={{ alignSelf: "flex-start" }}>
                    {lang === "fa" ? "راه ۱ • خودکار" : "Path 1 • Automatic"}
                  </span>
                  <strong style={{ fontSize: 14 }}>
                    {lang === "fa" ? "من بروم حلش کنم و گزارش بدهم" : "Let me fix it & report back"}
                  </strong>
                  <div className="cl-small cl-muted">
                    {lang === "fa"
                      ? "در صورت نیاز یک‌بار دسترسی ادمین (Allow) می‌گیرم، این کارهای ایمن را انجام می‌دهم و گزارش کاملش را می‌آورم:"
                      : "With one Allow prompt if needed, I'll run these safe steps and return a clear report:"}
                  </div>
                  <ul className="cl-small cl-soft" style={{ margin: "2px 0 0", paddingInlineStart: 18 }}>
                    {previewAutoSteps(incident, lang).map((s, i) => (
                      <li key={i}>{s}</li>
                    ))}
                  </ul>
                </div>
                <button
                  className="cl-btn cl-btn-primary"
                  disabled={fixing}
                  onClick={onRunAutoFix}
                >
                  {fixing
                    ? lang === "fa" ? "در حال حل مشکل..." : "Fixing..."
                    : lang === "fa" ? "باشه، برو حلش کن (Allow)" : "Fix It For Me (Allow)"}
                </button>
              </div>

              {/* Path 2: Guided Step-by-Step */}
              <div
                className="cl-card-sub"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  gap: 12,
                  borderColor: "rgba(56,189,248,0.35)"
                }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <span className="cl-pill cl-pill-info" style={{ alignSelf: "flex-start" }}>
                    {lang === "fa" ? "راه ۲ • مرحله‌به‌مرحله" : "Path 2 • Guided"}
                  </span>
                  <strong style={{ fontSize: 14 }}>
                    {lang === "fa" ? "خودم گام‌به‌گام بگویم، تو انجام بده" : "Step-by-step together"}
                  </strong>
                  <div className="cl-small cl-muted">
                    {learned
                      ? lang === "fa"
                        ? `${guidedSteps.length} مرحله از راه‌حل ذخیره‌شده خودت را نشان می‌دهم و اینجا تأیید می‌کنیم حل شد یا نه.`
                        : `Walk through your ${guidedSteps.length} saved step(s) and confirm if it's fixed.`
                      : lang === "fa"
                      ? `${guidedSteps.length} مرحله ساده را جلویت می‌گذارم؛ بعد از انجام بیا بگو حل شد یا هنوز مشکل هست.`
                      : `I'll show ${guidedSteps.length} clear step(s); come back and tell me if it worked.`}
                  </div>
                </div>
                <button className="cl-btn cl-btn-ghost" onClick={() => setView("guided")}>
                  {lang === "fa" ? "شروع راهنمای مرحله‌به‌مرحله ←" : "Start Step-by-Step →"}
                </button>
              </div>
            </div>

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
              <button className="cl-link-btn cl-small" onClick={() => setView("learn")}>
                {learned
                  ? lang === "fa" ? "ویرایش راه‌حلی که یاد دادم" : "Edit learned solution"
                  : lang === "fa" ? "خودم راه‌حل بهتری بلدم — به برنامه یاد بده" : "I know a better fix — teach CrashLens"}
              </button>
              <button
                className="cl-btn cl-btn-ghost cl-btn-sm"
                disabled={fixing}
                onClick={onCreateRestorePoint}
              >
                {lang === "fa" ? "ایجاد نقطه بازگشت (Restore Point)" : "Create Restore Point"}
              </button>
            </div>
          </>
        )}

        {/* VIEW 2: GUIDED CHECKLIST */}
        {view === "guided" && (
          <>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
                <strong>
                  {lang === "fa" ? "این مراحل را یکی‌یکی انجام بده و تیک بزن:" : "Follow these steps and check them off:"}
                </strong>
                <span className="cl-tabular cl-soft">
                  {doneCount}/{guidedSteps.length} ({pct}%)
                </span>
              </div>
              <div className="cl-bar-track cl-bar-thin">
                <div style={{ width: `${pct}%`, background: "var(--cl-ok)", borderRadius: 999 }} />
              </div>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {guidedSteps.map((st, idx) => {
                const isDone = !!checked[idx];
                return (
                  <label
                    key={idx}
                    className="cl-card-sub"
                    style={{
                      display: "flex",
                      gap: 10,
                      alignItems: "flex-start",
                      cursor: "pointer",
                      opacity: isDone ? 0.72 : 1,
                      borderInlineStart: `3px solid ${isDone ? "var(--cl-ok)" : "var(--cl-info)"}`
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={isDone}
                      onChange={(e) => setChecked({ ...checked, [idx]: e.target.checked })}
                    />
                    <span style={{ fontSize: 13, textDecoration: isDone ? "line-through" : "none" }}>
                      <strong>{idx + 1}.</strong> {st}
                    </span>
                  </label>
                );
              })}
            </div>

            <input
              className="cl-input"
              style={{ width: "100%" }}
              value={guidedNote}
              onChange={(e) => setGuidedNote(e.target.value)}
              placeholder={
                lang === "fa"
                  ? "یادداشت اختیاری (مثلاً: با مرحله ۲ درست شد)..."
                  : "Optional note (e.g. step 2 fixed it)..."
              }
            />

            {verifyResult && (
              <div
                className="cl-card-sub cl-small"
                style={{
                  borderColor: verifyResult.ok ? "rgba(52,211,153,0.4)" : "rgba(251,191,36,0.4)",
                  color: verifyResult.ok ? "var(--cl-ok)" : "var(--cl-warn)"
                }}
              >
                {verifyResult.ok ? "✓ " : "! "}
                {verifyResult.message}
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button className="cl-btn cl-btn-ghost" onClick={() => setView("choose")}>
                  {lang === "fa" ? "بازگشت" : "Back"}
                </button>
                <button
                  className="cl-btn cl-btn-ghost"
                  disabled={verifying}
                  onClick={async () => {
                    setVerifying(true);
                    try {
                      const res = await onVerifyState(incident);
                      setVerifyResult(res);
                    } finally {
                      setVerifying(false);
                    }
                  }}
                >
                  {verifying
                    ? lang === "fa" ? "در حال بررسی..." : "Checking..."
                    : lang === "fa" ? "بررسی مجدد سیستم" : "Verify System State"}
                </button>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button
                  className="cl-btn cl-btn-ghost"
                  disabled={submitting || fixing}
                  onClick={() => {
                    onCompleteGuided(guidedSteps, guidedNote, false, !!learned);
                    setView("learn");
                  }}
                >
                  {lang === "fa" ? "هنوز حل نشده" : "Still Not Fixed"}
                </button>
                <button
                  className="cl-btn cl-btn-primary"
                  disabled={submitting || fixing}
                  onClick={async () => {
                    setSubmitting(true);
                    try {
                      await onCompleteGuided(
                        guidedSteps.filter((_, i) => checked[i] || doneCount === 0),
                        guidedNote,
                        true,
                        !!learned
                      );
                    } finally {
                      setSubmitting(false);
                    }
                  }}
                >
                  {lang === "fa" ? "انجام شد و حل شد ✓" : "Done — Issue Fixed ✓"}
                </button>
              </div>
            </div>
          </>
        )}

        {/* VIEW 3: UNKNOWN PROBLEM / TEACH CRASHLENS */}
        {view === "learn" && (
          <>
            <div
              className="cl-card-sub"
              style={{
                borderColor: "var(--cl-warn-border)",
                background: "var(--cl-warn-dim)"
              }}
            >
              <strong style={{ fontSize: 13.5, color: "var(--cl-warn)" }}>
                {!known && !learned
                  ? lang === "fa"
                    ? "این مشکل به وجود آمده ولی من هنوز راه‌حل دقیقش را بلد نیستم."
                    : "This issue occurred, and I don't know a specific automatic fix for it yet."
                  : lang === "fa"
                  ? "تجربه و راه‌حل خودت را یاد بده تا من هم یاد بگیرم!"
                  : "Teach me your solution so I remember it next time!"}
              </strong>
              <div className="cl-small" style={{ marginTop: 6 }}>
                {lang === "fa"
                  ? "آیا پیش‌زمینه‌ای درباره این مشکل داری و خودت می‌توانی حلش کنی؟ اگر توانستی حلش کنی، اینجا برایم بنویس تا در حافظه محلی ذخیره شود و من هم یاد بگیرم."
                  : "Do you have context on what caused this and can you fix it yourself? If you solve it, write how below so CrashLens learns it locally for next time."}
              </div>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <label className="cl-small" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span style={{ fontWeight: 600 }}>
                  {lang === "fa" ? "پیش‌زمینه یا حدس شما درباره علت مشکل:" : "Your context / likely cause:"}
                </span>
                <input
                  className="cl-input"
                  style={{ width: "100%" }}
                  value={userContext}
                  onChange={(e) => setUserContext(e.target.value)}
                  placeholder={
                    lang === "fa"
                      ? "مثلاً: بعد از وصل کردن دانگل USB یا آپدیت درایور اتفاق افتاد..."
                      : "e.g., started after plugging in USB hub or updating driver..."
                  }
                />
              </label>

              <label className="cl-small" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span style={{ fontWeight: 600 }}>
                  {lang === "fa"
                    ? "چگونه حلش کردی؟ (هر مرحله در یک خط):"
                    : "How did you solve it? (one step per line):"}
                </span>
                <textarea
                  className="cl-input"
                  rows={4}
                  style={{ width: "100%", resize: "vertical", fontFamily: "inherit" }}
                  value={solutionText}
                  onChange={(e) => setSolutionText(e.target.value)}
                  placeholder={
                    lang === "fa"
                      ? "مثال:\nکابل DisplayPort را عوض کردم\nدرایور قبلی گرافیک را نصب کردم"
                      : "Example:\nSwapped DisplayPort cable\nRolled back GPU driver to previous version"
                  }
                />
              </label>
            </div>

            <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {(known || learned) && (
                  <button className="cl-btn cl-btn-ghost" onClick={() => setView("choose")}>
                    {lang === "fa" ? "بازگشت" : "Back"}
                  </button>
                )}
                {!known && (
                  <button className="cl-btn cl-btn-ghost" disabled={fixing} onClick={onRunAutoFix}>
                    {fixing
                      ? lang === "fa" ? "در حال بررسی..." : "Checking..."
                      : lang === "fa" ? "فقط بررسی عمومی ویندوز (DISM/SFC)" : "Try Generic Check (DISM/SFC)"}
                  </button>
                )}
              </div>
              <button
                className="cl-btn cl-btn-primary"
                disabled={!solutionText.trim() && !userContext.trim()}
                onClick={() => handleSave(true)}
              >
                {lang === "fa" ? "ذخیره، یادگیری و بستن خطا" : "Save, Learn & Close Issue"}
              </button>
            </div>
          </>
        )}
    </ModalFrame>
  );
}
