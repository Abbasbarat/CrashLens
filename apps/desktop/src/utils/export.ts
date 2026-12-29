import { pick, TRANSLATIONS } from "../i18n/translations";
import type { Incident, Language, SystemSummary } from "../types";

const VERSION_PREFIX_RE = /(?:driver|version|ver|build|os|windows|bios|release|kb|v)\.?\s*[:=]?\s*$/i;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const IPV6_RE = /\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{0,4}\b|\b::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}\b/gi;

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function replaceWholeWord(text: string, needle: string, replacement: string): string {
  const escaped = escapeRegex(needle);
  const re = new RegExp(`(^|[^A-Za-z0-9_])(${escaped})($|[^A-Za-z0-9_])`, "gi");
  return text.replace(re, `$1${replacement}$3`);
}

function maskIpv4SkippingVersions(text: string): string {
  return text.replace(IPV4_RE, (match, offset: number, source: string) => {
    const prefix = source.slice(Math.max(0, offset - 24), offset);
    if (VERSION_PREFIX_RE.test(prefix) || (match.startsWith("10.0.") && match.length <= 12)) {
      return match;
    }
    return "<IP>";
  });
}

export function redactText(text: string, sys: SystemSummary, enabled: boolean): string {
  if (!enabled) return text;
  let out = text
    .replace(/([A-Z]:\\Users\\)([^\\/\r\n]+)/gi, "$1<USER>")
    .replace(/(\/home\/)([^/\r\n]+)/g, "$1<USER>")
    .replace(/(\/Users\/)([^/\r\n]+)/g, "$1<USER>");

  if (sys.hostname.length >= 2) {
    out = replaceWholeWord(out, sys.hostname, "<PC-NAME>");
  }
  if (sys.username.length >= 2) {
    out = replaceWholeWord(out, sys.username, "<USER>");
  }
  if (sys.local_ip && sys.local_ip.length >= 4) {
    out = out.replace(new RegExp(escapeRegex(sys.local_ip), "g"), "<LOCAL-IP>");
  }
  out = maskIpv4SkippingVersions(out);
  out = out.replace(IPV6_RE, "<IPv6>");
  return out;
}

export function buildIncidentSummary(
  inc: Incident,
  sys: SystemSummary,
  lang: Language,
  redact: boolean
): string {
  const tr = TRANSLATIONS[lang];
  const host = redact ? "<PC-NAME>" : sys.hostname;
  const user = redact ? "<USER>" : sys.username;
  const ip = redact ? "<LOCAL-IP>" : (sys.local_ip ?? "—");
  const dumpPath = inc.dump ? redactText(inc.dump.path, sys, redact) : "—";
  const splitStr = inc.split.map((s) => `${tr.categories[s.category]} ${s.pct}%`).join(" / ");
  const firstStep = inc.fix_steps[0] ? pick(inc.fix_steps[0], lang) : "—";

  if (lang === "fa") {
    return [
      `=== گزارش CrashLens (۱۰۰٪ آفلاین) ===`,
      `سیستم: ${host} | کاربر: ${user} | IP: ${ip}`,
      `سیستم‌عامل: ${sys.os_name} (${sys.os_build})`,
      `حادثه: ${redactText(inc.title.fa, sys, redact)}`,
      `شدت: ${tr.severity[inc.severity]} | دسته: ${tr.categories[inc.category]} | اطمینان: ${inc.confidence}% (${splitStr})`,
      `کد خطا: ${inc.bugcheck_hex ?? "N/A"} | ماژول: ${inc.suspect_module ?? "N/A"}`,
      `Dump: ${dumpPath}`,
      `خلاصه: ${redactText(inc.story.fa, sys, redact)}`,
      `پیشنهاد اول: ${redactText(firstStep, sys, redact)}`
    ].join("\n");
  }
  return [
    `=== CrashLens Report (100% Offline) ===`,
    `Host: ${host} | User: ${user} | IP: ${ip}`,
    `OS: ${sys.os_name} (${sys.os_build})`,
    `Incident: ${redactText(inc.title.en, sys, redact)}`,
    `Severity: ${tr.severity[inc.severity]} | Category: ${tr.categories[inc.category]} | Confidence: ${inc.confidence}% (${splitStr})`,
    `BugCheck: ${inc.bugcheck_hex ?? "N/A"} | Module: ${inc.suspect_module ?? "N/A"}`,
    `Dump: ${dumpPath}`,
    `Summary: ${redactText(inc.story.en, sys, redact)}`,
    `First Step: ${redactText(firstStep, sys, redact)}`
  ].join("\n");
}
