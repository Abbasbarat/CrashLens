import { useId, useState } from "react";
import { pick, TRANSLATIONS } from "../i18n/translations";
import type { Incident, Language, SystemSummary } from "../types";
import { buildIncidentSummary, redactText } from "../utils/export";
import { ModalFrame } from "./ModalFrame";

interface Props {
  incident: Incident;
  system: SystemSummary;
  lang: Language;
  redact: boolean;
  onToggleRedact: (val: boolean) => void;
  onClose: () => void;
}

export function ExportModal({ incident, system, lang, redact, onToggleRedact, onClose }: Props) {
  const tr = TRANSLATIONS[lang];
  const titleId = useId();
  const [tab, setTab] = useState<"pdf" | "text">("pdf");
  const [copied, setCopied] = useState(false);
  const [copyErr, setCopyErr] = useState(false);

  const text = buildIncidentSummary(incident, system, lang, redact);
  const host = redact ? "<PC-NAME>" : system.hostname;
  const user = redact ? "<USER>" : system.username;

  const handleCopy = async () => {
    setCopyErr(false);
    try {
      if (!navigator.clipboard) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopyErr(true);
    }
  };

  return (
    <ModalFrame titleId={titleId} onClose={onClose}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
        <div>
          <div id={titleId} style={{ fontWeight: 700, fontSize: 16 }}>{tr.exportModal.title}</div>
          <div className="cl-small cl-muted">{tr.exportModal.subtitle}</div>
        </div>
        <button
          className="cl-mini-icon-btn no-print"
          aria-label={tr.exportModal.close}
          onClick={onClose}
          style={{ width: 28, height: 28 }}
        >
          ×
        </button>
      </div>

      <label className="cl-card-sub no-print" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, cursor: "pointer", fontSize: 12 }}>
        <span>{tr.exportModal.redact}</span>
        <input type="checkbox" checked={redact} onChange={(e) => onToggleRedact(e.target.checked)} />
      </label>

      <div className="cl-seg no-print" style={{ alignSelf: "flex-start" }}>
        <button className={tab === "pdf" ? "active" : ""} onClick={() => setTab("pdf")}>
          {tr.exportModal.pdfTab}
        </button>
        <button className={tab === "text" ? "active" : ""} onClick={() => setTab("text")}>
          {tr.exportModal.textTab}
        </button>
      </div>

      {tab === "pdf" ? (
        <div className="cl-pdf-sheet">
          <div style={{ display: "flex", justifyContent: "space-between", borderBottom: "1px solid #e5e7eb", paddingBottom: 8, gap: 8, flexWrap: "wrap" }}>
            <strong style={{ color: "#0f766e", fontSize: 14 }}>
              {lang === "fa" ? "گزارش عیب‌یابی CrashLens" : "CrashLens Diagnostic Report"}
            </strong>
            <span className="cl-mono" style={{ color: "#4b5563", fontSize: 12 }}>
              {host} • {user}
            </span>
          </div>
          <div style={{ fontWeight: 700, fontSize: 14 }}>{redactText(pick(incident.title, lang), system, redact)}</div>
          <div style={{ color: "#374151" }}>{redactText(pick(incident.story, lang), system, redact)}</div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
            <div style={{ background: "#f3f4f6", padding: 8, borderRadius: 6 }}>
              <strong>{tr.home.confidence}:</strong> {incident.confidence}%
            </div>
            <div style={{ background: "#f3f4f6", padding: 8, borderRadius: 6 }}>
              <strong>{lang === "fa" ? "ماژول:" : "Module:"}</strong>{" "}
              <span className="cl-mono">{incident.suspect_module ?? "N/A"}</span>
            </div>
          </div>
          <div>
            <strong>{tr.incidents.stepsTitle}:</strong>
            <ol style={{ margin: "6px 0 0", paddingInlineStart: 20, color: "#374151" }}>
              {incident.fix_steps.map((s, i) => (
                <li key={i}>{pick(s, lang)}</li>
              ))}
            </ol>
          </div>
        </div>
      ) : (
        <pre className="cl-code-box">{text}</pre>
      )}

      {copyErr && (
        <div className="cl-small" style={{ color: "var(--cl-crit)" }}>
          {lang === "fa" ? "کپی در کلیپ‌بورد ناموفق بود — متن را دستی انتخاب کنید." : "Clipboard copy failed — please select and copy manually."}
        </div>
      )}

      <div className="no-print" style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
        <button className="cl-btn cl-btn-ghost" onClick={onClose}>
          {tr.exportModal.close}
        </button>
        {tab === "text" ? (
          <button className="cl-btn cl-btn-primary" onClick={handleCopy}>
            {copied ? tr.exportModal.copied : tr.exportModal.copy}
          </button>
        ) : (
          <button className="cl-btn cl-btn-primary" onClick={() => window.print()}>
            {tr.exportModal.printPdf}
          </button>
        )}
      </div>
    </ModalFrame>
  );
}
