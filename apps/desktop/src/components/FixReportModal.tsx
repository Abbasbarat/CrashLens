import { useId } from "react";
import { pick } from "../i18n/translations";
import type { FixReport, Language } from "../types";
import { ModalFrame } from "./ModalFrame";

interface Props {
  report: FixReport;
  lang: Language;
  onRequestAdmin: () => void;
  onClose: () => void;
}

export function FixReportModal({ report, lang, onRequestAdmin, onClose }: Props) {
  const titleId = useId();
  return (
    <ModalFrame titleId={titleId} onClose={onClose}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0, flex: 1 }}>
          <span className={report.success ? "cl-pill cl-pill-ok" : "cl-pill cl-pill-warn"} style={{ alignSelf: "flex-start" }}>
            {report.success
              ? lang === "fa" ? "مشکل بررسی و برطرف شد" : "Issue Repaired"
              : lang === "fa" ? "تکمیل نشد — نیازمند ادمین / بررسی" : "Incomplete — Admin / Review Needed"}
          </span>
          <h3 id={titleId} style={{ margin: 0, fontSize: 16 }}>{pick(report.title, lang)}</h3>
        </div>
        <button className="cl-btn cl-btn-ghost" onClick={onClose}>
          {lang === "fa" ? "بستن" : "Close"}
        </button>
      </div>

      <div className="cl-card-sub">
        <div className="cl-small cl-soft" style={{ marginBottom: 4 }}>
          {lang === "fa" ? "مشکل چه بود؟" : "What was wrong?"}
        </div>
        <div>{pick(report.problem_summary, lang)}</div>
      </div>

      <div>
        <strong className="cl-small">
          {lang === "fa" ? "اقدامات انجام‌شده:" : "Actions performed:"}
        </strong>
        <div className="cl-small cl-muted" style={{ marginTop: 4 }}>{pick(report.actions_summary, lang)}</div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 10 }}>
          {report.steps.map((st, idx) => (
            <div
              key={idx}
              className="cl-card-sub"
              style={{
                display: "flex",
                gap: 10,
                alignItems: "flex-start",
                borderInlineStart: `3px solid ${st.ok ? "var(--cl-ok)" : "var(--cl-warn)"}`
              }}
            >
              <span style={{ color: st.ok ? "var(--cl-ok)" : "var(--cl-warn)", fontWeight: 700, flexShrink: 0 }}>
                {st.ok ? "✓" : "!"}
              </span>
              <div style={{ minWidth: 0, flex: 1, overflowWrap: "anywhere" }}>
                <div style={{ fontWeight: 600, fontSize: 12.5 }}>{pick(st.label, lang)}</div>
                <div className="cl-small cl-muted">{pick(st.detail, lang)}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div
        className="cl-card-sub"
        style={{
          borderColor: report.success ? "var(--cl-ok-border)" : "var(--cl-warn-border)",
          background: report.success ? "var(--cl-ok-dim)" : "var(--cl-warn-dim)"
        }}
      >
        <strong className="cl-small" style={{ color: report.success ? "var(--cl-ok)" : "var(--cl-warn)" }}>
          {lang === "fa" ? "نتیجه نهایی و گزارش:" : "Verification & Result:"}
        </strong>
        <div style={{ marginTop: 4 }}>{pick(report.verification, lang)}</div>
        {report.reboot_recommended && (
          <div className="cl-small" style={{ marginTop: 6, color: "var(--cl-warn)" }}>
            {lang === "fa"
              ? "پیشنهاد: یک‌بار سیستم را ری‌استارت کنید تا تنظیمات جدید شبکه/سیستم کامل اعمال شوند."
              : "Tip: Reboot Windows once so system/network repairs take full effect."}
          </div>
        )}
      </div>

      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, flexWrap: "wrap" }}>
        {report.needs_admin && (
          <button className="cl-btn cl-btn-primary" onClick={onRequestAdmin}>
            {lang === "fa" ? "اجرا با دسترسی ادمین (Allow)" : "Enable Admin Mode (Allow)"}
          </button>
        )}
        <button className={report.needs_admin ? "cl-btn cl-btn-ghost" : "cl-btn cl-btn-primary"} onClick={onClose}>
          {lang === "fa" ? "عالی، بستن گزارش" : "Done"}
        </button>
      </div>
    </ModalFrame>
  );
}
