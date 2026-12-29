import { useEffect, useState } from "react";
import {
  loadSettings,
  showMainWindow,
  startInternetPulseStream,
  startLiveTelemetryStream,
  toggleMiniMonitor
} from "../api/crashlens";
import { pick } from "../i18n/translations";
import type { InternetPulse, Language, LiveTelemetryFrame } from "../types";

function fmtRate(kbps: number): string {
  if (kbps >= 1024) return `${(kbps / 1024).toFixed(1)} MB/s`;
  return `${kbps.toFixed(0)} KB/s`;
}

export function MiniMonitor() {
  const [frame, setFrame] = useState<LiveTelemetryFrame | null>(null);
  const [pulse, setPulse] = useState<InternetPulse | null>(null);
  const [lang, setLang] = useState<Language>("fa");

  useEffect(() => {
    loadSettings()
      .then((st) => {
        setLang(st.language);
        document.documentElement.lang = st.language;
        document.documentElement.dir = st.language === "fa" ? "rtl" : "ltr";
        document.documentElement.setAttribute("data-theme", st.theme);
      })
      .catch(() => {
        document.documentElement.setAttribute("data-theme", "dark");
        document.documentElement.dir = "rtl";
      });
    const stopTel = startLiveTelemetryStream((f) => setFrame(f));
    const stopNet = startInternetPulseStream((p) => setPulse(p));
    return () => {
      stopTel();
      stopNet();
    };
  }, []);

  const cpu = frame?.sample.cpu_pct ?? 0;
  const ram = frame?.sample.ram_pct ?? 0;
  const disk = frame?.disk_active_pct ?? 0;
  const gpuTemp = frame?.sample.gpu_temp_c ?? null;
  const netColor =
    !pulse ? "var(--cl-text-soft)" : pulse.status === "ok" ? "var(--cl-ok)" : pulse.status === "warning" ? "var(--cl-warn)" : "var(--cl-crit)";

  return (
    <div className="cl-mini-shell">
      <div className="cl-mini-top" data-tauri-drag-region>
        <div style={{ display: "flex", alignItems: "center", gap: 6, pointerEvents: "none" }}>
          <span
            style={{
              width: 8,
              height: 8,
              borderRadius: "50%",
              background: netColor,
              display: "inline-block"
            }}
          />
          <strong style={{ fontSize: 12 }}>{lang === "fa" ? "ویجت شناور" : "Floating HUD"}</strong>
          <span className="cl-small cl-tabular" style={{ color: netColor }}>
            {pulse ? pick(pulse.label, lang) : "..."}
          </span>
        </div>
        <div style={{ display: "flex", gap: 4 }}>
          <button
            className="cl-mini-icon-btn"
            title={lang === "fa" ? "باز کردن داشبورد کامل" : "Open full dashboard"}
            onClick={() => showMainWindow()}
          >
            ⤢
          </button>
          <button
            className="cl-mini-icon-btn"
            title={lang === "fa" ? "مخفی کردن" : "Hide"}
            onClick={() => toggleMiniMonitor()}
          >
            ×
          </button>
        </div>
      </div>

      <div className="cl-mini-grid">
        <div className="cl-mini-cell">
          <span className="cl-mini-lbl">CPU</span>
          <strong className="cl-mini-val" style={{ color: cpu >= 90 ? "var(--cl-crit)" : "var(--cl-primary)" }}>
            {cpu.toFixed(0)}%
          </strong>
        </div>
        <div className="cl-mini-cell">
          <span className="cl-mini-lbl">RAM</span>
          <strong className="cl-mini-val" style={{ color: ram >= 88 ? "var(--cl-warn)" : "var(--cl-info)" }}>
            {ram.toFixed(0)}%
          </strong>
        </div>
        <div className="cl-mini-cell">
          <span className="cl-mini-lbl">Disk</span>
          <strong className="cl-mini-val" style={{ color: disk >= 90 ? "var(--cl-crit)" : "var(--cl-ok)" }}>
            {disk.toFixed(0)}%
          </strong>
        </div>
        <div className="cl-mini-cell">
          <span className="cl-mini-lbl">GPU</span>
          <strong className="cl-mini-val" style={{ color: (gpuTemp ?? 0) >= 82 ? "var(--cl-crit)" : "var(--cl-warn)" }}>
            {gpuTemp !== null ? `${gpuTemp.toFixed(0)}°` : "—"}
          </strong>
        </div>
      </div>

      <div className="cl-mini-foot cl-mono">
        <span>↓ {fmtRate(frame?.net_rx_kbps ?? 0)}</span>
        <span>↑ {fmtRate(frame?.net_tx_kbps ?? 0)}</span>
        <span style={{ color: "var(--cl-text-soft)" }}>
          {frame ? `${frame.ram_used_gb.toFixed(1)}/${frame.ram_total_gb.toFixed(0)}GB` : ""}
        </span>
      </div>
    </div>
  );
}
