import type { Language } from "../types";

export function LogoIcon() {
  return (
    <svg viewBox="0 0 28 28" width="28" height="28" fill="none" aria-hidden="true">
      <rect width="28" height="28" rx="8" fill="var(--cl-primary-dim)" stroke="var(--cl-primary-border)" strokeWidth="1.2" />
      <circle cx="13" cy="13" r="6.5" stroke="var(--cl-primary)" strokeWidth="2" />
      <path d="M9.5 13h2l1.2-2.8L14.2 15.5l1.2-2.5h1.5" stroke="var(--cl-primary)" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M18 18l4.2 4.2" stroke="var(--cl-primary)" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  );
}

export function HealthGauge({ score, lang = "fa" }: { score: number; lang?: Language }) {
  const r = 46;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - score / 100);
  const stroke = score >= 80 ? "var(--cl-ok)" : score >= 60 ? "var(--cl-warn)" : "var(--cl-crit)";
  return (
    <svg
      style={{ direction: "ltr" }}
      viewBox="0 0 120 120"
      width="110"
      height="110"
      role="img"
      aria-label={lang === "fa" ? `امتیاز سلامت ${score} از ۱۰۰` : `Health score ${score} of 100`}
    >
      <circle cx="60" cy="60" r={r} fill="none" stroke="var(--cl-border)" strokeWidth="9" />
      <circle
        cx="60"
        cy="60"
        r={r}
        fill="none"
        stroke={stroke}
        strokeWidth="9"
        strokeLinecap="round"
        strokeDasharray={c.toFixed(1)}
        strokeDashoffset={offset.toFixed(1)}
        transform="rotate(-90 60 60)"
        style={{ transition: "stroke-dashoffset 0.35s ease, stroke 0.25s ease" }}
      />
      <text x="60" y="61" textAnchor="middle" fill="var(--cl-text)" fontSize="26" fontWeight="700" className="cl-tabular">
        {score}
      </text>
      <text x="60" y="79" textAnchor="middle" fill="var(--cl-text-muted)" fontSize="12">
        / 100
      </text>
    </svg>
  );
}

interface FlightSamplePoint {
  ts_epoch_ms: number;
  gpu_temp_c: number | null;
  gpu_load_pct: number | null;
  cpu_pct: number;
  ram_pct: number;
  is_burst: boolean;
}

/**
 * Flight Recorder chart using real `ts_epoch_ms` axis deltas and honest series fallback:
 * plots GPU Temp/Load when available, otherwise plots CPU/RAM honestly (fixing B27).
 */
export function FlightChart({ samples, lang }: { samples: FlightSamplePoint[]; lang: Language }) {
  if (!samples.length) return null;
  const w = 520;
  const h = 152;
  const padL = 36;
  const padR = 14;
  const padT = 16;
  const padB = 26;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const hasGpuTemp = samples.some((s) => s.gpu_temp_c !== null);
  const hasGpuLoad = samples.some((s) => s.gpu_load_pct !== null);

  const tMin = samples[0].ts_epoch_ms;
  const tMax = samples[samples.length - 1].ts_epoch_ms;
  const span = Math.max(tMax - tMin, 1000);
  const xAt = (ts: number) => padL + ((ts - tMin) / span) * plotW;
  const yAt = (v: number) => padT + (1 - Math.min(100, Math.max(0, v)) / 105) * plotH;

  const primarySeries = samples
    .filter((s) => (hasGpuTemp ? s.gpu_temp_c !== null : true))
    .map((s) => ({ ts: s.ts_epoch_ms, v: hasGpuTemp ? (s.gpu_temp_c as number) : s.cpu_pct }));
  const secondarySeries = samples
    .filter((s) => (hasGpuLoad ? s.gpu_load_pct !== null : true))
    .map((s) => ({ ts: s.ts_epoch_ms, v: hasGpuLoad ? (s.gpu_load_pct as number) : s.ram_pct }));

  const primaryPts = primarySeries.map((p) => `${xAt(p.ts).toFixed(1)},${yAt(p.v).toFixed(1)}`).join(" ");
  const secondaryPts = secondarySeries.map((p) => `${xAt(p.ts).toFixed(1)},${yAt(p.v).toFixed(1)}`).join(" ");
  const burstSample = samples.find((s) => s.is_burst);

  const tickCount = Math.min(samples.length, 5);
  const ticks: FlightSamplePoint[] = [];
  for (let i = 0; i < tickCount; i++) {
    const idx = Math.round((i / Math.max(tickCount - 1, 1)) * (samples.length - 1));
    ticks.push(samples[idx]);
  }

  const label1 = hasGpuTemp
    ? lang === "fa" ? "دمای GPU (°C)" : "GPU Temp (°C)"
    : lang === "fa" ? "بار CPU (%)" : "CPU Load (%)";
  const label2 = hasGpuLoad
    ? lang === "fa" ? "بار GPU (%)" : "GPU Load (%)"
    : lang === "fa" ? "مصرف RAM (%)" : "RAM Usage (%)";

  return (
    <div>
      <div style={{ width: "100%", overflowX: "auto" }} dir="ltr">
        <svg viewBox={`0 0 ${w} ${h}`} style={{ width: "100%", minWidth: 320, display: "block" }}>
          {[0, 50, 100].map((v) => (
            <g key={v}>
              <line x1={padL} y1={yAt(v)} x2={w - padR} y2={yAt(v)} stroke="var(--cl-border)" strokeDasharray="3,4" />
              <text x={padL - 6} y={yAt(v) + 4} textAnchor="end" fill="var(--cl-text-soft)" fontSize="12">
                {v}
              </text>
            </g>
          ))}
          {burstSample && (
            <rect
              x={xAt(burstSample.ts_epoch_ms)}
              y={padT}
              width={Math.max(0, w - padR - xAt(burstSample.ts_epoch_ms))}
              height={plotH}
              fill="var(--cl-warn-dim)"
            />
          )}
          <polyline points={secondaryPts} fill="none" stroke="var(--cl-info)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          <polyline points={primaryPts} fill="none" stroke="var(--cl-crit)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          {ticks.map((tk, i) => {
            const deltaSec = Math.round((tMax - tk.ts_epoch_ms) / 1000);
            return (
              <text key={i} x={xAt(tk.ts_epoch_ms)} y={h - 6} textAnchor="middle" fill="var(--cl-text-soft)" fontSize="12">
                {deltaSec <= 0 ? "0s" : `-${deltaSec}s`}
              </text>
            );
          })}
        </svg>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 16, fontSize: 12, color: "var(--cl-text-muted)", marginTop: 6 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <span style={{ width: 10, height: 10, borderRadius: "50%", background: "var(--cl-crit)" }} />
          {label1}
        </span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <span style={{ width: 10, height: 10, borderRadius: "50%", background: "var(--cl-info)" }} />
          {label2}
        </span>
      </div>
    </div>
  );
}

/** Smooth live SVG area sparkline used on the 1-second Home Pulse cards. */
export function Sparkline({
  values,
  color,
  max = 100
}: {
  values: number[];
  color: string;
  max?: number;
}) {
  const data = values.length >= 2 ? values : [0, values[0] ?? 0];
  const w = 180;
  const h = 42;
  const step = w / Math.max(data.length - 1, 1);
  const pts = data.map((v, i) => {
    const x = i * step;
    const y = h - 3 - (Math.min(max, Math.max(0, v)) / Math.max(max, 1)) * (h - 6);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `0,${h} ${pts.join(" ")} ${w},${h}`;
  return (
    <div dir="ltr">
      <svg viewBox={`0 0 ${w} ${h}`} style={{ width: "100%", height: 42, display: "block" }} preserveAspectRatio="none">
        <polygon points={area} fill={color} fillOpacity="0.16" />
        <polyline points={pts.join(" ")} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </div>
  );
}
