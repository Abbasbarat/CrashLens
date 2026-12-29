import { useMemo, useState } from "react";
import { pick } from "../i18n/translations";
import type {
  DnsBenchmarkItem,
  DnsBenchmarkReport,
  DnsProfile,
  Language,
  MtuDiscoveryReport,
  NetLevel,
  NetProbeReport,
  NetworkEvent,
  ReachabilityReport,
  SitePingResult,
  TracertReport
} from "../types";
import { IconScan } from "./Icons";

interface Props {
  report: NetProbeReport | null;
  reachability: ReachabilityReport | null;
  dnsCatalog: DnsProfile[];
  dnsBenchmark: DnsBenchmarkReport | null;
  dnsBenchmarking: boolean;
  mtuReport: MtuDiscoveryReport | null;
  mtuRunning: boolean;
  tracert: TracertReport | null;
  tracertRunning: boolean;
  scanning: boolean;
  reachScanning: boolean;
  fixingKey: string | null;
  lang: Language;
  networkEvents: NetworkEvent[];
  onScan: () => void;
  onCheckReachability: () => void;
  onRunDnsBenchmark: () => void;
  onRunMtuDiscovery: () => void;
  onRunTracert: (target: string) => void;
  onFix: (fixId: string) => void;
  onFixAll: () => void;
  onUndo: () => void;
}

function maskIp(ip: string): string {
  if (!ip) return "—";
  if (ip.includes(".")) {
    const parts = ip.split(".");
    if (parts.length === 4) return `${parts[0]}.•••.•••.${parts[3]}`;
  }
  return `${ip.slice(0, 4)}••••`;
}

function pingColor(ms: number | null): string {
  if (ms === null) return "var(--cl-crit)";
  if (ms <= 120) return "var(--cl-ok)";
  if (ms <= 280) return "var(--cl-info)";
  return "var(--cl-warn)";
}

function siteStatusPill(s: SitePingResult): string {
  if (s.online) return "cl-pill cl-pill-ok";
  if (s.status === "restricted") return "cl-pill cl-pill-warn";
  return "cl-pill cl-pill-crit";
}

function siteStatusText(s: SitePingResult, lang: Language): string {
  if (s.online) return lang === "fa" ? "آنلاین" : "Online";
  if (s.status === "blocked") return lang === "fa" ? "فیلتر / مسدود" : "Blocked";
  if (s.status === "restricted") return lang === "fa" ? "محدود (403)" : "Restricted";
  if (s.status === "dns_error") return lang === "fa" ? "خطای DNS" : "DNS Fail";
  return lang === "fa" ? "قطع" : "Offline";
}

function pillForLevel(lv: NetLevel): string {
  if (lv === "ok") return "cl-pill cl-pill-ok";
  if (lv === "warning") return "cl-pill cl-pill-warn";
  if (lv === "error") return "cl-pill cl-pill-crit";
  return "cl-pill cl-pill-info";
}

function labelForLevel(lv: NetLevel, lang: Language): string {
  if (lang === "fa") {
    return lv === "ok" ? "سالم" : lv === "warning" ? "هشدار" : lv === "error" ? "مشکل" : "یادداشت";
  }
  return lv === "ok" ? "OK" : lv === "warning" ? "Warn" : lv === "error" ? "Error" : "Info";
}

function formatTime(ms: number, lang: Language): string {
  try {
    return new Intl.DateTimeFormat(lang === "fa" ? "fa-IR" : "en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    }).format(new Date(ms));
  } catch {
    return "";
  }
}

export function NetworkDoctorPage({
  report,
  reachability,
  dnsCatalog,
  dnsBenchmark,
  dnsBenchmarking,
  mtuReport,
  mtuRunning,
  tracert,
  tracertRunning,
  scanning,
  reachScanning,
  fixingKey,
  lang,
  networkEvents,
  onScan,
  onCheckReachability,
  onRunDnsBenchmark,
  onRunMtuDiscovery,
  onRunTracert,
  onFix,
  onFixAll,
  onUndo
}: Props) {
  const [filter, setFilter] = useState<"all" | NetLevel>("all");
  const [dnsGroupFilter, setDnsGroupFilter] = useState<"all" | "iran_isp" | "iran_anti_sanction" | "global">("all");
  const [query, setQuery] = useState("");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [techKey, setTechKey] = useState<string | null>(null);
  const [hideIp, setHideIp] = useState(false);
  const [copiedIp, setCopiedIp] = useState(false);

  const dnsRows = useMemo(() => {
    const benchMap = new Map<string, DnsBenchmarkItem>();
    for (const item of dnsBenchmark?.items ?? []) {
      benchMap.set(item.profile.id, item);
    }
    const base = dnsCatalog.length > 0 ? dnsCatalog : (dnsBenchmark?.items ?? []).map((i) => i.profile);
    return base
      .filter((p) => dnsGroupFilter === "all" || p.group === dnsGroupFilter)
      .map((p) => ({ profile: p, bench: benchMap.get(p.id) ?? null }));
  }, [dnsCatalog, dnsBenchmark, dnsGroupFilter]);

  const dnsPoisoned = (report?.findings ?? []).some(
    (f) => f.key.startsWith("dns") && (f.detail.includes("10.10.34.") || f.detail.includes("POISONED"))
  );
  const globalDownIranUp = (reachability?.iran_online ?? 0) > 0 && (reachability?.global_online ?? 0) === 0;

  const iranSites = useMemo(
    () => (reachability?.sites ?? []).filter((s) => s.group === "iran"),
    [reachability]
  );
  const globalSites = useMemo(
    () => (reachability?.sites ?? []).filter((s) => s.group === "global"),
    [reachability]
  );

  const reachSummary = useMemo(() => {
    if (!reachability) return "";
    const ir = reachability.iran_online;
    const gl = reachability.global_online;
    if (ir > 0 && gl > 0) {
      return lang === "fa"
        ? "هم اینترنت داخلی و هم اینترنت خارجی برقرار است."
        : "Both domestic (Iran) and international internet are reachable.";
    }
    if (ir > 0 && gl === 0) {
      return lang === "fa"
        ? "فقط اینترنت داخلی وصل است — احتمال اختلال یا قطع بین‌الملل."
        : "Only domestic (Iran) sites replied — international access appears down.";
    }
    if (ir === 0 && gl > 0) {
      return lang === "fa"
        ? "اینترنت خارجی وصل است، اما سایت‌های ایرانی از این IP/VPN پاسخ ندادند."
        : "Global internet is online; domestic Iran sites did not respond via this IP/VPN.";
    }
    return lang === "fa"
      ? "هیچ‌کدام از سایت‌های داخلی و خارجی پاسخ ندادند."
      : "Neither domestic nor international sites responded.";
  }, [reachability, lang]);

  const handleCopyIp = async () => {
    const ip = reachability?.identity.ip;
    if (!ip) return;
    try {
      await navigator.clipboard.writeText(ip);
      setCopiedIp(true);
      setTimeout(() => setCopiedIp(false), 1800);
    } catch { /* ignore */ }
  };

  const fixableCount = useMemo(
    () =>
      (report?.findings ?? []).filter(
        (f) => (f.level === "error" || f.level === "warning") && f.fix_id
      ).length,
    [report]
  );

  const counts = useMemo(() => {
    const c = { all: 0, ok: 0, info: 0, warning: 0, error: 0 };
    for (const f of report?.findings ?? []) {
      c.all += 1;
      c[f.level] += 1;
    }
    return c;
  }, [report]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (report?.findings ?? []).filter((f) => {
      if (filter !== "all" && f.level !== filter) return false;
      if (!q) return true;
      return (
        f.title.fa.toLowerCase().includes(q) ||
        f.title.en.toLowerCase().includes(q) ||
        f.summary.fa.toLowerCase().includes(q) ||
        f.summary.en.toLowerCase().includes(q) ||
        f.detail.toLowerCase().includes(q) ||
        f.key.toLowerCase().includes(q)
      );
    });
  }, [report, filter, query]);

  const gwOk = report?.findings.some((f) => f.key === "gateway" && f.level === "ok") ?? false;
  const inetOk = report?.internet_open ?? false;

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 12, alignItems: "flex-end" }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18 }}>
            {lang === "fa" ? "دکتر اینترنت و شبکه" : "Internet & Network Doctor"}
          </h2>
          <div className="cl-small cl-muted">
            {lang === "fa"
              ? "بررسی زنده باز بودن اینترنت، DNSهای ایران و بین‌الملل، پروکسی‌ها، Hosts، سرویس‌ها، DoH، TLS و MTU"
              : "Live check of reachability, Iran & global DNS, proxies, Hosts, services, DoH, TLS & MTU"}
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {fixableCount >= 1 && (
            <button className="cl-btn cl-btn-primary" onClick={onFixAll} disabled={fixingKey !== null}>
              {fixingKey === "all"
                ? lang === "fa" ? "در حال رفع همه..." : "Fixing all..."
                : lang === "fa" ? `رفع همه ایرادات شبکه (${fixableCount})` : `Fix All (${fixableCount})`}
            </button>
          )}
          {report?.can_undo && (
            <button className="cl-btn cl-btn-ghost" onClick={onUndo} disabled={fixingKey !== null}>
              {lang === "fa" ? "بازگردانی آخرین تغییر (Undo)" : "Undo Last Fix"}
            </button>
          )}
          <button className="cl-btn cl-btn-ghost" onClick={onScan} disabled={scanning}>
            <span className={scanning ? "cl-spin" : ""}><IconScan /></span>
            <span>{scanning ? (lang === "fa" ? "در حال بررسی..." : "Checking...") : (lang === "fa" ? "بررسی مجدد اینترنت" : "Re-Scan Internet")}</span>
          </button>
        </div>
      </div>

      {/* Verdict Banner + Visual Route Diagram (Device -> Gateway -> Internet) at TOP */}
      <div
        className="cl-card"
        style={{
          borderColor:
            report?.overall === "error"
              ? "var(--cl-crit-border)"
              : report?.overall === "warning"
              ? "var(--cl-warn-border)"
              : "var(--cl-ok-border)"
        }}
      >
        <div className="cl-net-hero">
          <div style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 0, flex: 1 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span className={report ? pillForLevel(report.overall) : "cl-pill cl-pill-info"}>
                {report
                  ? report.internet_open
                    ? lang === "fa" ? "اینترنت باز است" : "Internet Open"
                    : lang === "fa" ? "اینترنت محدود / قطع" : "Limited / Offline"
                  : scanning
                  ? lang === "fa" ? "در حال بررسی..." : "Checking..."
                  : lang === "fa" ? "بررسی نشده" : "Not Checked"}
              </span>
              {report?.latency_ms !== null && report?.latency_ms !== undefined && (
                <span className="cl-pill cl-pill-teal cl-tabular">{report.latency_ms} ms</span>
              )}
              {report?.active_adapter && (
                <span className="cl-small cl-soft">{report.active_adapter}</span>
              )}
            </div>
            <div style={{ fontSize: 17, fontWeight: 700 }}>
              {report
                ? pick(report.headline, lang)
                : scanning
                ? lang === "fa" ? "در حال تست لایه‌های مختلف اتصال..." : "Testing all network layers..."
                : lang === "fa" ? "برای شروع، روی «بررسی مجدد اینترنت» بزنید." : "Click Re-Scan Internet to start diagnostics."}
            </div>
            <div className="cl-small cl-muted">
              {report ? pick(report.explain, lang) : lang === "fa" ? "بررسی فقط‌خواندنی و بدون باز شدن پنجره سیاه." : "Read-only silent probes."}
            </div>
            {report && (
              <div className="cl-small cl-soft">
                {lang === "fa" ? "آخرین بررسی:" : "Last checked:"} {formatTime(report.checked_at_ms, lang)}
              </div>
            )}
          </div>
          <div
            className="cl-route-diagram"
            dir="ltr"
            aria-label={lang === "fa" ? "نمودار زنده مسیر اتصال به اینترنت" : "Live internet connection route diagram"}
          >
            {/* Node 1: PC */}
            <div className="cl-route-stage">
              <div className="cl-route-node cl-route-ok">
                <span className="cl-route-ring" aria-hidden="true" />
                <svg className="cl-route-ico" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <rect x="3" y="4" width="18" height="12" rx="2.5" />
                  <path d="M8 20h8M12 16v4" />
                </svg>
                <span className="cl-route-title">{lang === "fa" ? "سیستم" : "PC"}</span>
              </div>
              <span className="cl-route-meta">{report?.active_adapter ? report.active_adapter.slice(0, 14) : (lang === "fa" ? "آماده" : "Ready")}</span>
            </div>

            {/* Link 1: PC <-> Router */}
            <div className={`cl-route-link ${gwOk ? "ok" : "warn"}`} aria-hidden="true">
              <span className="cl-route-track" />
              {gwOk && (
                <>
                  <span className="cl-route-packet out" />
                  <span className="cl-route-packet in" />
                </>
              )}
              {!gwOk && <span className="cl-route-dot-warn" />}
            </div>

            {/* Node 2: Router / Gateway */}
            <div className="cl-route-stage">
              <div className={`cl-route-node ${gwOk ? "cl-route-ok" : "cl-route-warn"}`}>
                <span className="cl-route-ring" aria-hidden="true" />
                <svg className="cl-route-ico" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <rect x="3" y="13" width="18" height="7" rx="2" />
                  <path d="M7 16.5h.01M10.5 16.5h.01M16 16.5h2M8 9.5a5.5 5.5 0 018 0M10.2 11.7a2.5 2.5 0 013.6 0M6 13l-1-5" />
                </svg>
                <span className="cl-route-title">{lang === "fa" ? "مودم" : "Router"}</span>
              </div>
              <span className="cl-route-meta cl-mono">{report?.gateway_ip ?? "—"}</span>
            </div>

            {/* Link 2: Router <-> Internet */}
            <div className={`cl-route-link ${inetOk ? "ok" : scanning ? "warn" : "err"}`} aria-hidden="true">
              <span className="cl-route-track" />
              {inetOk ? (
                <>
                  <span className="cl-route-packet out delay" />
                  <span className="cl-route-packet in delay" />
                </>
              ) : !scanning ? (
                <span className="cl-route-break">×</span>
              ) : (
                <span className="cl-route-dot-warn" />
              )}
            </div>

            {/* Node 3: Internet */}
            <div className="cl-route-stage">
              <div className={`cl-route-node ${inetOk ? "cl-route-ok" : scanning ? "cl-route-warn" : "cl-route-err"}`}>
                <span className="cl-route-ring" aria-hidden="true" />
                <svg className="cl-route-ico" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <circle cx="12" cy="12" r="8.5" />
                  <path d="M3.5 12h17M12 3.5a13 13 0 010 17M12 3.5a13 13 0 000 17" />
                </svg>
                <span className="cl-route-title">{lang === "fa" ? "اینترنت" : "Internet"}</span>
              </div>
              <span className="cl-route-meta cl-tabular">
                {report?.latency_ms !== null && report?.latency_ms !== undefined
                  ? `${report.latency_ms} ms`
                  : inetOk
                  ? (lang === "fa" ? "متصل" : "Online")
                  : (lang === "fa" ? "قطع" : "Offline")}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Public IP / Location + Iran & Global Reachability */}
      <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <strong style={{ fontSize: 15 }}>
                {lang === "fa" ? "IP عمومی، موقعیت و پینگ سایت‌های داخلی/خارجی" : "Public IP, Location & Iran / Global Reachability"}
              </strong>
              {reachability && (
                <>
                  <span className={reachability.iran_online > 0 ? "cl-pill cl-pill-ok cl-tabular" : "cl-pill cl-pill-crit cl-tabular"}>
                    {lang === "fa"
                      ? `ایران: ${reachability.iran_online}/${reachability.iran_total}`
                      : `IR: ${reachability.iran_online}/${reachability.iran_total}`}
                  </span>
                  <span className={reachability.global_online > 0 ? "cl-pill cl-pill-ok cl-tabular" : "cl-pill cl-pill-crit cl-tabular"}>
                    {lang === "fa"
                      ? `خارجی: ${reachability.global_online}/${reachability.global_total}`
                      : `Global: ${reachability.global_online}/${reachability.global_total}`}
                  </span>
                </>
              )}
            </div>
            <div className="cl-small cl-muted">
              {reachScanning && !reachability
                ? lang === "fa" ? "در حال تشخیص IP، کشور و گرفتن پینگ سایت‌ها..." : "Detecting public IP, location & checking sites..."
                : reachSummary || (lang === "fa" ? "تست هم‌زمان سایت‌های ایرانی و بین‌المللی روی HTTPS واقعی" : "Parallel HTTPS reachability test for domestic & global sites")}
            </div>
          </div>
          <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={onCheckReachability} disabled={reachScanning}>
            <span className={reachScanning ? "cl-spin" : ""}><IconScan /></span>
            <span>{reachScanning ? (lang === "fa" ? "در حال تست..." : "Testing...") : (lang === "fa" ? "تست مجدد IP و پینگ" : "Refresh IP & Ping")}</span>
          </button>
        </div>

        {/* Public IP / Location Bar */}
        <div className="cl-card-sub" style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 18 }}>
            <div>
              <div className="cl-small cl-muted">{lang === "fa" ? "آی‌پی عمومی شما" : "Public IP"}</div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <strong className="cl-mono" style={{ fontSize: 16 }}>
                  {reachability?.identity.success
                    ? hideIp ? maskIp(reachability.identity.ip) : reachability.identity.ip
                    : reachScanning ? "..." : (lang === "fa" ? "در دسترس نیست" : "Unavailable")}
                </strong>
                {reachability?.identity.success && (
                  <>
                    <button className="cl-link-btn cl-small" onClick={() => setHideIp((v) => !v)}>
                      {hideIp ? (lang === "fa" ? "نمایش" : "Show") : (lang === "fa" ? "مخفی" : "Hide")}
                    </button>
                    <button className="cl-link-btn cl-small" onClick={handleCopyIp}>
                      {copiedIp ? (lang === "fa" ? "کپی شد" : "Copied") : (lang === "fa" ? "کپی" : "Copy")}
                    </button>
                  </>
                )}
              </div>
            </div>
            <div>
              <div className="cl-small cl-muted">{lang === "fa" ? "لوکیشن (کشور / شهر)" : "Location"}</div>
              <strong style={{ fontSize: 14 }}>
                {reachability?.identity.success ? (
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                    {reachability.identity.country_code && (
                      <span className="cl-pill cl-pill-info cl-mono" style={{ fontSize: 11, padding: "1px 7px" }}>
                        {reachability.identity.country_code.toUpperCase()}
                      </span>
                    )}
                    <span>
                      {[reachability.identity.city, reachability.identity.country].filter(Boolean).join(", ") ||
                        (lang === "fa" ? "نامشخص" : "Unknown")}
                    </span>
                  </span>
                ) : "—"}
              </strong>
            </div>
            <div>
              <div className="cl-small cl-muted">{lang === "fa" ? "سرویس‌دهنده (ISP)" : "ISP"}</div>
              <span style={{ fontSize: 13.5, fontWeight: 600 }}>
                {reachability?.identity.isp || "—"}
              </span>
            </div>
          </div>
          {reachability?.identity.source && reachability.identity.success && (
            <span className="cl-small cl-soft cl-mono">{reachability.identity.source}</span>
          )}
        </div>

        {/* 2-Column Ping Grid: Domestic Iran vs International Global */}
        {reachability && (
          <div className="cl-grid-2">
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "0 2px" }}>
                <strong style={{ fontSize: 13.5, display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span className="cl-pill cl-pill-teal cl-mono" style={{ fontSize: 11, padding: "1px 6px" }}>IR</span>
                  <span>{lang === "fa" ? "سایت‌های داخلی (ایران)" : "Domestic Sites (Iran)"}</span>
                </strong>
                <span className="cl-small cl-soft cl-tabular">
                  {reachability.iran_online}/{reachability.iran_total}
                </span>
              </div>
              {iranSites.map((s) => (
                <div key={s.host} className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, padding: "8px 10px" }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: 12.5 }}>{s.label}</div>
                    <div className="cl-small cl-soft cl-mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {s.host}{s.resolved_ip ? ` • ${s.resolved_ip}` : ""}
                    </div>
                    {!s.online && (
                      <div className="cl-small" style={{ color: s.status === "restricted" ? "var(--cl-warn)" : "var(--cl-crit)" }}>
                        {pick(s.reason, lang)}
                      </div>
                    )}
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                    {s.online && s.ping_ms !== null && (
                      <strong className="cl-tabular cl-small" style={{ color: pingColor(s.ping_ms) }}>
                        {s.ping_ms} ms
                      </strong>
                    )}
                    <span className={siteStatusPill(s)} title={pick(s.reason, lang)}>
                      {siteStatusText(s, lang)}
                    </span>
                  </div>
                </div>
              ))}
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "0 2px" }}>
                <strong style={{ fontSize: 13.5, display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span className="cl-pill cl-pill-info cl-mono" style={{ fontSize: 11, padding: "1px 6px" }}>GL</span>
                  <span>{lang === "fa" ? "سایت‌های خارجی (بین‌المللی)" : "Global Sites (International)"}</span>
                </strong>
                <span className="cl-small cl-soft cl-tabular">
                  {reachability.global_online}/{reachability.global_total}
                </span>
              </div>
              {globalSites.map((s) => (
                <div key={s.host} className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, padding: "8px 10px" }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: 12.5 }}>{s.label}</div>
                    <div className="cl-small cl-soft cl-mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {s.host}{s.resolved_ip ? ` • ${s.resolved_ip}` : ""}
                    </div>
                    {!s.online && (
                      <div className="cl-small" style={{ color: s.status === "restricted" ? "var(--cl-warn)" : "var(--cl-crit)" }}>
                        {pick(s.reason, lang)}
                      </div>
                    )}
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                    {s.online && s.ping_ms !== null && (
                      <strong className="cl-tabular cl-small" style={{ color: pingColor(s.ping_ms) }}>
                        {s.ping_ms} ms
                      </strong>
                    )}
                    <span className={siteStatusPill(s)} title={pick(s.reason, lang)}>
                      {siteStatusText(s, lang)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Iranian ISP, Anti-Sanction & Global DNS Switcher + Live Benchmark */}
      <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
          <div>
            <strong style={{ fontSize: 15 }}>
              {lang === "fa"
                ? "دی‌ان‌اس‌های داخلی ایران، ضدتحریم و بین‌المللی (مخابرات، شاتل، رسپینا، شکن و...)"
                : "Iran ISP, Anti-Sanction & Global DNS Switcher"}
            </strong>
            <div className="cl-small cl-muted">
              {lang === "fa"
                ? "تست سرعت و مسمومیت DNS (10.10.34.x) روی پورت 53 و اعمال یک‌کلیکی با قابلیت بازگردانی (DHCP / Undo)"
                : "Benchmark UDP 53 latency & DNS poisoning (10.10.34.x), apply with one click or revert to DHCP"}
            </div>
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button className="cl-btn cl-btn-primary cl-btn-sm" disabled={dnsBenchmarking || fixingKey !== null} onClick={onRunDnsBenchmark}>
              <span className={dnsBenchmarking ? "cl-spin" : ""}><IconScan /></span>
              <span>
                {dnsBenchmarking
                  ? lang === "fa" ? "در حال تست..." : "Testing..."
                  : lang === "fa" ? "تست سرعت و مسمومیت DNSها" : "Benchmark All DNS"}
              </span>
            </button>
            <button
              className="cl-btn cl-btn-ghost cl-btn-sm"
              disabled={fixingKey !== null}
              onClick={() => onFix("set-dns-dhcp")}
            >
              {lang === "fa" ? "بازگردانی به DHCP" : "Reset to DHCP"}
            </button>
          </div>
        </div>

        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {(
            [
              ["all", lang === "fa" ? `همه (${dnsCatalog.length})` : `All (${dnsCatalog.length})`],
              ["iran_isp", lang === "fa" ? "داخلی و ISP ایران" : "Iran ISP / DCI"],
              ["iran_anti_sanction", lang === "fa" ? "ضدتحریم و گیمینگ" : "Anti-Sanction"],
              ["global", lang === "fa" ? "بین‌المللی" : "Global"]
            ] as const
          ).map(([grp, label]) => (
            <button
              key={grp}
              className={`cl-chip ${dnsGroupFilter === grp ? "active" : ""}`}
              onClick={() => setDnsGroupFilter(grp)}
            >
              {label}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          {dnsRows.map(({ profile: p, bench }) => {
            const isFastest = dnsBenchmark?.fastest_id === p.id;
            const isFastestDom = dnsBenchmark?.fastest_domestic_id === p.id && !isFastest;
            const fixId = `set-dns:${p.id}`;
            const dohId = `set-doh:${p.id}`;
            const badgeClass =
              bench?.status === "ok"
                ? "cl-pill cl-pill-ok"
                : bench?.status === "domestic_only"
                ? "cl-pill cl-pill-info"
                : bench?.status === "poisoned"
                ? "cl-pill cl-pill-warn"
                : bench?.status === "timeout"
                ? "cl-pill cl-pill-crit"
                : "cl-pill cl-pill-info";
            return (
              <div
                key={p.id}
                className="cl-card-sub"
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 10,
                  borderInlineStart:
                    bench?.status === "ok"
                      ? "3px solid var(--cl-ok)"
                      : bench?.status === "poisoned"
                      ? "3px solid var(--cl-warn)"
                      : bench?.status === "timeout"
                      ? "3px solid var(--cl-crit)"
                      : undefined
                }}
              >
                <div style={{ minWidth: 220, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <strong style={{ fontSize: 13 }}>{pick(p.name, lang)}</strong>
                    <span className="cl-mono cl-small cl-soft">
                      {p.primary} / {p.secondary}
                    </span>
                    {isFastest && (
                      <span className="cl-pill cl-pill-ok">
                        {lang === "fa" ? "سریع‌ترین" : "Fastest"}
                      </span>
                    )}
                    {isFastestDom && (
                      <span className="cl-pill cl-pill-teal">
                        {lang === "fa" ? "سریع‌ترین داخلی" : "Fastest IR"}
                      </span>
                    )}
                    {p.doh_template && (
                      <span className="cl-pill cl-pill-info" style={{ fontSize: 11.5, padding: "1px 7px" }}>
                        DoH
                      </span>
                    )}
                  </div>
                  <div className="cl-small cl-muted" style={{ marginTop: 2 }}>
                    {bench ? pick(bench.status_note, lang) : pick(p.note, lang)}
                  </div>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0, flexWrap: "wrap" }}>
                  {bench && (
                    <span className={badgeClass + " cl-tabular"}>
                      {bench.status === "poisoned"
                        ? lang === "fa" ? "مسموم" : "Poisoned"
                        : bench.latency_ms !== null
                        ? `${bench.latency_ms} ms`
                        : lang === "fa" ? "تایم‌اوت" : "Timeout"}
                    </span>
                  )}
                  <button
                    className="cl-btn cl-btn-ghost cl-btn-sm"
                    disabled={fixingKey !== null}
                    onClick={() => onFix(fixId)}
                  >
                    {fixingKey === fixId
                      ? lang === "fa" ? "در حال اعمال..." : "Applying..."
                      : lang === "fa" ? "اعمال" : "Apply"}
                  </button>
                  {p.doh_template && (
                    <button
                      className="cl-btn cl-btn-primary cl-btn-sm"
                      disabled={fixingKey !== null}
                      title={p.doh_template}
                      onClick={() => onFix(dohId)}
                    >
                      {fixingKey === dohId
                        ? "..."
                        : lang === "fa" ? "اعمال DoH" : "Enable DoH"}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Iran-Specific Troubleshooting Playbook & Optimal MTU Discovery */}
      <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
          <strong style={{ fontSize: 14 }}>
            {lang === "fa"
              ? "یافتن MTU بهینه و چک‌لیست ترابل‌شوت ایران"
              : "Optimal MTU Finder & Iran Troubleshooting Checklist"}
          </strong>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              className="cl-btn cl-btn-primary cl-btn-sm"
              disabled={mtuRunning}
              onClick={onRunMtuDiscovery}
            >
              {mtuRunning
                ? lang === "fa" ? "در حال تست MTU..." : "Probing MTU..."
                : lang === "fa" ? "یافتن MTU بهینه" : "Find Optimal MTU"}
            </button>
            {mtuReport?.ok && mtuReport.recommended_mtu && mtuReport.recommended_mtu !== mtuReport.current_mtu && (
              <button
                className="cl-btn cl-btn-ghost cl-btn-sm"
                disabled={fixingKey !== null}
                onClick={() => onFix(`set-mtu:${mtuReport.recommended_mtu}`)}
              >
                {lang === "fa"
                  ? `اعمال MTU ${mtuReport.recommended_mtu}`
                  : `Apply MTU ${mtuReport.recommended_mtu}`}
              </button>
            )}
          </div>
        </div>
        {mtuReport && (
          <div className="cl-card-sub cl-small" style={{ borderInlineStart: `3px solid ${mtuReport.ok ? "var(--cl-ok)" : "var(--cl-warn)"}` }}>
            {pick(mtuReport.summary, lang)}
            {mtuReport.current_mtu && (
              <span className="cl-soft cl-mono">
                {" "}
                • {lang === "fa" ? `MTU فعلی: ${mtuReport.current_mtu}` : `Current: ${mtuReport.current_mtu}`}
              </span>
            )}
          </div>
        )}
        <div className="cl-grid-2">
          <div className="cl-card-sub" style={{ borderInlineStart: dnsPoisoned ? "3px solid var(--cl-warn)" : undefined }}>
            <div style={{ fontWeight: 600, fontSize: 12.5 }}>
              {lang === "fa" ? "۱. مسمومیت DNS (10.10.34.x) ← فعال‌سازی DoH" : "1. DNS Poisoning → Enable DoH"}
            </div>
            <div className="cl-small cl-muted">
              {lang === "fa"
                ? "اگر DNS معمولی دستکاری می‌شود، با دکمه «اعمال DoH» روی کلودفلر، گوگل، شکن یا ۴۰۳، درخواست‌ها روی پورت 443 رمزنگاری می‌شوند."
                : "Plain UDP 53 is easily spoofed — DoH encrypts DNS inside HTTPS."}
            </div>
          </div>
          <div className="cl-card-sub" style={{ borderInlineStart: globalDownIranUp ? "3px solid var(--cl-warn)" : undefined }}>
            <div style={{ fontWeight: 600, fontSize: 12.5 }}>
              {lang === "fa" ? "۲. اختلال بین‌الملل ← DNS مخابرات (217.218.127.127)" : "2. Global Disruption → Iran DCI DNS"}
            </div>
            <div className="cl-small cl-muted">
              {lang === "fa"
                ? "هنگام قطع یا کندی شدید سایت‌های خارجی، استفاده موقت از مخابرات/شاتل/آسیاتک باعث پایداری سایت‌های داخلی و بانکی می‌شود."
                : "During international outages, Mokhaberat/ISP DNS keeps domestic sites reliable."}
            </div>
          </div>
          <div className="cl-card-sub">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
              <span style={{ fontWeight: 600, fontSize: 12.5 }}>
                {lang === "fa" ? "۳. اختلال و تأخیر IPv6 در ایران" : "3. Broken IPv6 Routing"}
              </span>
              <button className="cl-link-btn cl-small" disabled={fixingKey !== null} onClick={() => onFix("prefer-ipv4")}>
                {lang === "fa" ? "اولویت IPv4" : "Prefer IPv4"}
              </button>
            </div>
            <div className="cl-small cl-muted">
              {lang === "fa"
                ? "بسیاری از ISPها IPv6 ناقص دارند که باعث Timeout طولانی می‌شود؛ اولویت‌دادن به IPv4 (0x20) مشکل را کم می‌کند."
                : "Partial IPv6 causes slow fallbacks — preferring IPv4 (0x20) resolves stalls."}
            </div>
          </div>
          <div className="cl-card-sub">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
              <span style={{ fontWeight: 600, fontSize: 12.5 }}>
                {lang === "fa" ? "۴. پاک‌سازی کش DNS / پشته Winsock" : "4. Flush DNS / Reset Stack"}
              </span>
              <button className="cl-link-btn cl-small" disabled={fixingKey !== null} onClick={() => onFix("flush-dns")}>
                {lang === "fa" ? "Flush DNS" : "Flush DNS"}
              </button>
            </div>
            <div className="cl-small cl-muted">
              {lang === "fa"
                ? "پس از قطع ناگهانی VPN، پاک کردن کش DNS یا استفاده از رفع خطای شبکه ویندوز سریع‌ترین راه‌حل اولیه است."
                : "Flushing stale DNS entries after VPN disconnects clears routing glitches."}
            </div>
          </div>
        </div>
      </div>

      {/* Filters & Search */}
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", justifyContent: "space-between" }}>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {(["all", "error", "warning", "info", "ok"] as const).map((lv) => (
            <button key={lv} className={`cl-chip ${filter === lv ? "active" : ""}`} onClick={() => setFilter(lv)}>
              {lv === "all" ? (lang === "fa" ? "همه" : "All") : labelForLevel(lv, lang)} ({counts[lv]})
            </button>
          ))}
        </div>
        <input
          className="cl-input"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={lang === "fa" ? "جستجو در بررسی‌های شبکه (DNS، Proxy، TLS)..." : "Search network checks (DNS, Proxy, TLS)..."}
        />
      </div>

      {/* Expandable Diagnostic Cards */}
      <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {!report && scanning ? (
          <div className="cl-small cl-muted">{lang === "fa" ? "در حال اجرای تست‌های شبکه..." : "Running network probes..."}</div>
        ) : !report && !scanning ? (
          <div className="cl-small cl-muted" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span>{lang === "fa" ? "گزارش شبکه در دسترس نیست." : "No network report loaded."}</span>
            <button className="cl-btn cl-btn-ghost cl-btn-sm" onClick={onScan}>
              {lang === "fa" ? "تلاش مجدد" : "Retry"}
            </button>
          </div>
        ) : filtered.length === 0 ? (
          <div className="cl-small cl-muted">{lang === "fa" ? "موردی با این فیلتر یافت نشد." : "No matching checks."}</div>
        ) : (
          filtered.map((f) => {
            const open = expandedKey === f.key;
            const showTech = techKey === f.key;
            return (
              <div
                key={f.key}
                className={`cl-event-row ${
                  f.level === "error" ? "cl-event-crit" : f.level === "warning" ? "cl-event-warn" : f.level === "ok" ? "cl-event-ok" : "cl-event-info"
                }`}
              >
                <div
                  className="cl-accordion-trigger"
                  role="button"
                  tabIndex={0}
                  aria-expanded={open}
                  onClick={() => setExpandedKey(open ? null : f.key)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setExpandedKey(open ? null : f.key);
                    }
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
                    <span className={pillForLevel(f.level)}>{labelForLevel(f.level, lang)}</span>
                    <strong style={{ fontSize: 13 }}>{pick(f.title, lang)}</strong>
                  </div>
                  <span className="cl-small cl-soft">{open ? "▲" : "▼"}</span>
                </div>
                {open && (
                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 8,
                      marginTop: 8,
                      paddingTop: 8,
                      borderTop: "1px solid var(--cl-border)"
                    }}
                  >
                    <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                      <span style={{ fontSize: 12.5 }}>{pick(f.summary, lang)}</span>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        {f.fix_id && (
                          <button
                            className="cl-btn cl-btn-primary cl-btn-sm"
                            disabled={fixingKey !== null}
                            onClick={() => onFix(f.fix_id as string)}
                          >
                            {fixingKey === f.fix_id
                              ? lang === "fa" ? "در حال رفع..." : "Fixing..."
                              : lang === "fa" ? "رفع ایراد" : "Fix Issue"}
                          </button>
                        )}
                        <button
                          className="cl-link-btn cl-small"
                          onClick={() => setTechKey(showTech ? null : f.key)}
                        >
                          {showTech ? (lang === "fa" ? "بستن فنی" : "Hide log") : (lang === "fa" ? "جزئیات فنی" : "Details")}
                        </button>
                      </div>
                    </div>
                    {showTech && (
                      <pre className="cl-code-box cl-mono">{f.detail || "—"}</pre>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Quick Traceroute (SysOpsBits-inspired hop check) */}
      <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
          <strong style={{ fontSize: 14 }}>
            {lang === "fa" ? "تست مسیر بسته‌ها (Tracert)" : "Quick Route Trace (Tracert)"}
          </strong>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {["217.218.127.127", "1.1.1.1", "8.8.8.8", "digikala.com", "google.com"].map((tgt) => (
              <button
                key={tgt}
                className="cl-btn cl-btn-ghost cl-btn-sm cl-mono"
                disabled={tracertRunning}
                onClick={() => onRunTracert(tgt)}
              >
                {tgt}
              </button>
            ))}
          </div>
        </div>
        {tracertRunning && (
          <div className="cl-small cl-muted">
            {lang === "fa" ? "در حال ردیابی گام‌های مسیر (حداکثر ۱۰ گام)..." : "Tracing up to 10 hops..."}
          </div>
        )}
        {tracert && !tracertRunning && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <div className="cl-small" style={{ color: tracert.ok ? "var(--cl-ok)" : "var(--cl-warn)" }}>
              {pick(tracert.summary, lang)}
            </div>
            {tracert.hops.length > 0 && (
              <pre className="cl-code-box cl-mono">{tracert.hops.join("\n")}</pre>
            )}
          </div>
        )}
      </div>

      {/* Windows Network Event Log History */}
      <div className="cl-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <strong style={{ fontSize: 14 }}>
            {lang === "fa" ? "تاریخچه هشدارهای واقعی شبکه ویندوز" : "Windows Network Warning History"}
          </strong>
          <span className="cl-pill cl-pill-info cl-tabular">{networkEvents.length}</span>
        </div>
        {networkEvents.length === 0 ? (
          <div className="cl-small cl-muted">
            {lang === "fa" ? "هیچ هشدار واقعی قطعی/DNS در لاگ ویندوز ثبت نشده است." : "No real NIC/DNS warnings logged."}
          </div>
        ) : (
          networkEvents.slice(0, 15).map((ne, i) => (
            <div key={i} className="cl-card-sub" style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: 12.5 }}>
              <div>
                <strong>{ne.adapter}</strong> — {pick(ne.summary, lang)}
                <div className="cl-small cl-soft">{formatTime(ne.ts_epoch_ms, lang)}</div>
              </div>
              <span className={ne.severity === "critical" ? "cl-pill cl-pill-crit" : ne.severity === "warning" ? "cl-pill cl-pill-warn" : "cl-pill cl-pill-info"}>
                {ne.severity === "critical"
                  ? lang === "fa" ? "بحرانی" : "Critical"
                  : ne.severity === "warning"
                  ? lang === "fa" ? "هشدار" : "Warning"
                  : lang === "fa" ? "اطلاع" : "Info"}
              </span>
            </div>
          ))
        )}
      </div>
    </>
  );
}
