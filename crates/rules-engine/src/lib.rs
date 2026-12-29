use core_domain::{
    Category, CategorySplit, DiagnosticSnapshot, DriverInfo, DumpSummary, HealthScore, Incident,
    LocalizedText, RawCollectionBundle, RawEvent, Severity, SystemSummary, TelemetrySample,
};
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashMap;

const BSOD_JSON: &str = include_str!("../../../rules/bsod_codes.json");
const RULES_JSON: &str = include_str!("../../../rules/correlation_rules.json");

const CORRELATION_WINDOW_MS: i64 = 10 * 60 * 1000;
const CHANGE_WINDOW_MS: i64 = 72 * 60 * 60 * 1000;
const THIRTY_DAYS_MS: i64 = 30 * 24 * 60 * 60 * 1000;

const IGNORED_MODULES: &[&str] = &["ntdll.dll", "kernel32.dll", "kernelbase.dll", "ucrtbase.dll"];

#[derive(Debug, Clone, Deserialize)]
struct BsodRule {
    code: String,
    code_num: u32,
    #[allow(dead_code)]
    name: String,
    primary_category: Category,
    base_hardware_pct: u8,
    title: LocalizedText,
    summary: LocalizedText,
    steps: LocalizedSteps,
}

#[derive(Debug, Clone, Deserialize)]
struct CorrelationRule {
    id: String,
    category: Category,
    severity: Severity,
    providers: Vec<String>,
    event_ids: Vec<u32>,
    hardware_pct: u8,
    secondary_category: Category,
    title: LocalizedText,
    summary: LocalizedText,
    steps: LocalizedSteps,
}

#[derive(Debug, Clone, Deserialize)]
struct LocalizedSteps {
    fa: Vec<String>,
    en: Vec<String>,
}

impl LocalizedSteps {
    fn into_localized(&self) -> Vec<LocalizedText> {
        let len = self.fa.len().max(self.en.len());
        (0..len)
            .map(|i| {
                LocalizedText::new(
                    self.fa.get(i).cloned().unwrap_or_default(),
                    self.en.get(i).cloned().unwrap_or_default(),
                )
            })
            .collect()
    }
}

static BSOD_RULES: Lazy<Vec<BsodRule>> =
    Lazy::new(|| serde_json::from_str(BSOD_JSON).expect("valid embedded bsod_codes.json"));
static CORRELATION_RULES: Lazy<Vec<CorrelationRule>> =
    Lazy::new(|| serde_json::from_str(RULES_JSON).expect("valid embedded correlation_rules.json"));

/// Runs the 100% offline correlation & health scoring engine over a raw OS bundle.
pub fn analyze_bundle(
    bundle: RawCollectionBundle,
    telemetry: Vec<TelemetrySample>,
    db_size_bytes: u64,
    service_running: bool,
    burst_events_24h: u32,
    burst_seconds_24h: u32,
) -> DiagnosticSnapshot {
    let now = bundle.collected_at_ms;
    let mut incidents: Vec<Incident> = Vec::new();
    let mut consumed_event_ids: HashMap<String, bool> = HashMap::new();

    // 1. Correlate kernel crash dumps.
    for (idx, dump) in bundle.dumps.iter().enumerate() {
        if dump.format == "MDMP-USER" {
            continue;
        }
        incidents.push(build_dump_incident(
            idx,
            dump,
            &bundle,
            &telemetry,
            &mut consumed_event_ids,
        ));
    }

    // 2. Correlate & deduplicate Windows Error Reporting (Application EventID 1001).
    // Windows re-logs queued WER reports from ReportQueue on every boot/retry, so group
    // by (EventName, P1..P4) signature to avoid inflating 1 old report into 7+ "new BSODs".
    let has_recent_kp41_or_dump = bundle.dumps.iter().any(|d| d.format != "MDMP-USER")
        || bundle.events.iter().any(|e| {
            e.ts_epoch_ms >= now.saturating_sub(THIRTY_DAYS_MS)
                && ((e.provider.to_lowercase().contains("kernel-power") && e.event_id == 41)
                    || (e.provider.to_lowercase().contains("eventlog") && e.event_id == 6008))
        });
    let has_display_tdr = bundle.events.iter().any(|e| {
        e.ts_epoch_ms >= now.saturating_sub(THIRTY_DAYS_MS)
            && e.provider.to_lowercase().contains("display")
            && e.event_id == 4101
    });

    let mut wer_groups: HashMap<String, (RawEvent, u32)> = HashMap::new();
    for ev in &bundle.events {
        if ev.provider.contains("Windows Error Reporting") && ev.event_id == 1001 {
            if let Some(sig) = wer_dedupe_key(&ev.message) {
                consumed_event_ids.insert(ev.id.clone(), true);
                let entry = wer_groups
                    .entry(sig)
                    .or_insert_with(|| (ev.clone(), 0));
                entry.1 = entry.1.saturating_add(1);
                if ev.ts_epoch_ms > entry.0.ts_epoch_ms {
                    entry.0 = ev.clone();
                }
            }
        }
    }

    let mut wer_reports_30d: u32 = 0;
    let mut live_kernel_events_30d: u32 = 0;
    for (_sig, (ev, retry_count)) in wer_groups {
        if ev.ts_epoch_ms >= now.saturating_sub(THIRTY_DAYS_MS) {
            wer_reports_30d = wer_reports_30d.saturating_add(1);
            if ev.message.contains("LiveKernelEvent") {
                live_kernel_events_30d = live_kernel_events_30d.saturating_add(1);
            }
        }
        if let Some(inc) = build_wer_incident(
            &ev,
            retry_count,
            has_recent_kp41_or_dump,
            has_display_tdr,
            &telemetry,
        ) {
            incidents.push(inc);
        }
    }

    // 3. Correlate remaining high-signal OS events (WHEA, Display TDR, AppCrash, AppHang, Disk/NTFS, KP41, SCM, OOM).
    for ev in &bundle.events {
        if consumed_event_ids.contains_key(&ev.id) {
            continue;
        }
        if let Some(rule) = find_correlation_rule(ev) {
            if rule.id == "WIN-PWR-KP41-ALONE"
                && incidents
                    .iter()
                    .any(|i| i.severity == Severity::Critical && (i.ts_epoch_ms - ev.ts_epoch_ms).abs() <= CORRELATION_WINDOW_MS)
            {
                continue;
            }
            incidents.push(build_event_incident(
                ev,
                rule,
                &bundle,
                &telemetry,
                &mut consumed_event_ids,
            ));
        } else if ev.provider.contains("Service Control Manager")
            && matches!(ev.event_id, 7000 | 7001 | 7023 | 7024 | 7031 | 7034)
        {
            consumed_event_ids.insert(ev.id.clone(), true);
            incidents.push(build_scm_incident(ev));
        } else if ev.provider.contains("Resource-Exhaustion-Detector") && ev.event_id == 2004 {
            consumed_event_ids.insert(ev.id.clone(), true);
            incidents.push(build_oom_incident(ev));
        }
    }

    // Drop redundant WIN-PWR-KP41-ALONE entries whenever a real critical crash/WHEA incident
    // occurred inside the same correlation window (regardless of event arrival order!).
    let crit_times: Vec<i64> = incidents
        .iter()
        .filter(|i| i.severity == Severity::Critical && i.rule_id != "WIN-PWR-KP41-ALONE")
        .map(|i| i.ts_epoch_ms)
        .collect();
    incidents.retain(|i| {
        i.rule_id != "WIN-PWR-KP41-ALONE"
            || !crit_times
                .iter()
                .any(|&t| (t - i.ts_epoch_ms).abs() <= CORRELATION_WINDOW_MS)
    });

    // 4. Add recent OS / driver update markers with collision-free IDs.
    for (idx, upd) in bundle.updates.iter().take(12).enumerate() {
        incidents.push(Incident {
            id: format!("upd-{}-{}-{idx}", upd.kb_id.replace(' ', "_"), upd.installed_at_ms),
            ts_epoch_ms: upd.installed_at_ms,
            severity: Severity::Info,
            category: Category::Update,
            confidence: 95,
            split: vec![CategorySplit {
                category: Category::Update,
                pct: 100,
            }],
            occurrence_30d: 1,
            rule_id: "WIN-CHG-UPD-0019".to_string(),
            title: LocalizedText::new(
                format!("نصب آپدیت: {}", upd.title),
                format!("Update installed: {}", upd.title),
            ),
            short_reason: LocalizedText::new(
                "به‌عنوان نقطه مرجع زمانی ثبت شد تا تغییرات قبل از کرش مشخص باشد.",
                "Recorded as a change marker to pinpoint what changed before crashes.",
            ),
            story: LocalizedText::new(
                format!("آپدیت «{}» ({}) روی سیستم ثبت شد.", upd.title, upd.kb_id),
                format!("Update \"{}\" ({}) was recorded on the timeline.", upd.title, upd.kb_id),
            ),
            change_context: if upd.success {
                LocalizedText::new("نصب موفق", "Installed cleanly")
            } else {
                LocalizedText::new("نصب ناموفق / نیازمند توجه", "Install issue")
            },
            evidence: vec![LocalizedText::new(
                format!("منبع: {} • شناسه: {}", upd.source, upd.kb_id),
                format!("Source: {} • ID: {}", upd.source, upd.kb_id),
            )],
            fix_steps: vec![LocalizedText::new(
                "نیازی به اقدام نیست؛ این مورد فقط برای ردیابی تغییرات ثبت شده است.",
                "No action needed — logged strictly for change correlation.",
            )],
            bugcheck_hex: None,
            bugcheck_name: None,
            suspect_module: None,
            raw_events: Vec::new(),
            dump: None,
            flight_samples: Vec::new(),
        });
    }

    // 5. Network drop summary — now includes real raw_events!
    if !bundle.network_events.is_empty() {
        let latest = bundle
            .network_events
            .iter()
            .max_by_key(|e| e.ts_epoch_ms)
            .unwrap();
        let count = bundle.network_events.len() as u32;
        let raw_events: Vec<RawEvent> = bundle
            .network_events
            .iter()
            .take(10)
            .enumerate()
            .map(|(i, ne)| RawEvent {
                id: format!("net-{}-{i}", ne.ts_epoch_ms),
                source: "System".into(),
                provider: ne.provider.clone(),
                event_id: ne.event_id,
                level: ne.severity,
                ts_epoch_ms: ne.ts_epoch_ms,
                message: ne.raw_message.clone(),
                extra: serde_json::Value::Null,
            })
            .collect();
        incidents.push(Incident {
            id: format!("net-summary-{}", latest.ts_epoch_ms),
            ts_epoch_ms: latest.ts_epoch_ms,
            severity: Severity::Warning,
            category: Category::Network,
            confidence: 86,
            split: vec![
                CategorySplit {
                    category: Category::Network,
                    pct: 86,
                },
                CategorySplit {
                    category: Category::Driver,
                    pct: 14,
                },
            ],
            occurrence_30d: count,
            rule_id: "WIN-NET-LINK-0027".to_string(),
            title: LocalizedText::new(
                format!("قطعی یا ناپایداری شبکه ({count} رویداد روی {})", latest.adapter),
                format!("Network instability ({count} events on {})", latest.adapter),
            ),
            short_reason: LocalizedText::new(
                latest.summary.fa.clone(),
                latest.summary.en.clone(),
            ),
            story: LocalizedText::new(
                format!("در ۳۰ روز اخیر {count} مورد قطع لینک، Wi-Fi یا تایم‌اوت DNS روی «{}» ثبت شد. پیام واقعی آخر: {}", latest.adapter, latest.raw_message),
                format!("{count} link-drop, WLAN, or DNS timeout events occurred on \"{}\". Latest Windows message: {}", latest.adapter, latest.raw_message),
            ),
            change_context: latest.summary.clone(),
            evidence: bundle
                .network_events
                .iter()
                .take(4)
                .map(|ne| {
                    LocalizedText::new(
                        format!("EventID {} ({}): {}", ne.event_id, ne.provider, ne.summary.fa),
                        format!("EventID {} ({}): {}", ne.event_id, ne.provider, ne.summary.en),
                    )
                })
                .collect(),
            fix_steps: vec![
                LocalizedText::new(
                    "کابل شبکه یا کیفیت سیگنال Wi-Fi و مودم را بررسی کنید.",
                    "Check Ethernet cable seating or Wi-Fi signal stability.",
                ),
                LocalizedText::new(
                    "در صورت تکرار، نسخه پایدار درایور کارت شبکه را بررسی کنید.",
                    "If drops persist, verify the NIC/WLAN driver version.",
                ),
            ],
            bugcheck_hex: None,
            bugcheck_name: None,
            suspect_module: Some(latest.adapter.clone()),
            raw_events,
            dump: None,
            flight_samples: Vec::new(),
        });
    }

    // 30-day counts excluding Network summaries, Update markers & deduplicated WER retries (keep their retry_count).
    let mut counts: HashMap<String, u32> = HashMap::new();
    for inc in &incidents {
        if inc.ts_epoch_ms >= now.saturating_sub(THIRTY_DAYS_MS)
            && inc.category != Category::Network
            && inc.category != Category::Update
            && !inc.rule_id.starts_with("WIN-WER-")
        {
            *counts.entry(inc.rule_id.clone()).or_insert(0) += 1;
        }
    }
    for inc in &mut incidents {
        if inc.category != Category::Network
            && inc.category != Category::Update
            && !inc.rule_id.starts_with("WIN-WER-")
        {
            if let Some(&c) = counts.get(&inc.rule_id) {
                inc.occurrence_30d = c;
            }
        }
    }

    incidents.sort_by(|a, b| {
        b.ts_epoch_ms
            .cmp(&a.ts_epoch_ms)
            .then_with(|| b.severity.cmp(&a.severity))
    });

    let mut drivers: Vec<DriverInfo> = bundle.drivers;
    for drv in &mut drivers {
        let mod_low = drv.module_name.to_lowercase();
        if mod_low.is_empty() || !mod_low.ends_with(".sys") {
            continue;
        }
        for inc in &incidents {
            if inc
                .suspect_module
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case(&mod_low))
            {
                drv.linked_incident_ids.push(inc.id.clone());
            }
        }
    }

    let whea_count_30d = bundle
        .events
        .iter()
        .filter(|e| {
            e.ts_epoch_ms >= now.saturating_sub(THIRTY_DAYS_MS)
                && e.provider.to_lowercase().contains("whea")
        })
        .count() as u32;
    let kernel_power_41_30d = bundle
        .events
        .iter()
        .filter(|e| {
            e.ts_epoch_ms >= now.saturating_sub(THIRTY_DAYS_MS)
                && e.provider.to_lowercase().contains("kernel-power")
                && e.event_id == 41
        })
        .count() as u32;

    let health = compute_health_score(
        &incidents,
        &bundle.disks,
        &drivers,
        &bundle.boot_phases,
        &bundle.network_events,
        whea_count_30d,
        now,
    );

    DiagnosticSnapshot {
        generated_at_ms: now,
        system: bundle.system.unwrap_or_else(fallback_system_summary),
        health,
        incidents,
        sensors: bundle.sensors,
        disks: bundle.disks,
        drivers,
        updates: bundle.updates,
        boot_phases: bundle.boot_phases,
        startup_apps: bundle.startup_apps,
        network_events: bundle.network_events,
        recent_telemetry: telemetry.into_iter().rev().take(120).rev().collect(),
        live_events: bundle.live_events,
        top_processes: bundle.top_processes,
        whea_count_30d,
        kernel_power_41_30d,
        wer_reports_30d,
        live_kernel_events_30d,
        ram_diag_status: bundle.ram_diag_status,
        db_size_bytes,
        service_running,
        burst_events_24h,
        burst_seconds_24h,
        collector_warnings: bundle.warnings,
        window_hours: 24,
        is_admin: false,
        resolved_markers: Vec::new(),
        fix_reports: Vec::new(),
        learned_solutions: Vec::new(),
    }
}

fn extract_wer_param(msg: &str, marker: &str) -> Option<String> {
    let rest = msg.split(marker).nth(1)?.trim_start();
    let tok = rest
        .split(|c: char| c.is_whitespace() || c == '|')
        .next()?
        .trim_matches(|c: char| matches!(c, ',' | ';' | ')'));
    if tok.is_empty()
        || tok.ends_with(':')
        || tok.eq_ignore_ascii_case("response")
        || tok.eq_ignore_ascii_case("cab")
    {
        return None;
    }
    Some(tok.to_string())
}

fn wer_dedupe_key(msg: &str) -> Option<String> {
    let ev_name = extract_wer_param(msg, "Event Name:").unwrap_or_default();
    let kind = if ev_name.eq_ignore_ascii_case("BlueScreen") || (!msg.contains("Event Name:") && msg.contains("BlueScreen")) {
        "BSOD"
    } else if ev_name.eq_ignore_ascii_case("LiveKernelEvent") || (!msg.contains("Event Name:") && msg.contains("LiveKernelEvent")) {
        "LKE"
    } else if ev_name.eq_ignore_ascii_case("AppTermFailureEvent") || (!msg.contains("Event Name:") && msg.contains("AppTermFailureEvent")) {
        "APPTERM"
    } else {
        return None;
    };
    let p1 = extract_wer_param(msg, "P1:").unwrap_or_default().to_lowercase();
    let p2 = extract_wer_param(msg, "P2:").unwrap_or_default().to_lowercase();
    let p3 = extract_wer_param(msg, "P3:").unwrap_or_default().to_lowercase();
    let p4 = extract_wer_param(msg, "P4:").unwrap_or_default().to_lowercase();
    if kind == "APPTERM" && p1.is_empty() && p2.is_empty() {
        return Some("APPTERM|empty-queue".to_string());
    }
    Some(format!("{kind}|{p1}|{p2}|{p3}|{p4}"))
}

fn build_wer_incident(
    ev: &RawEvent,
    retry_count: u32,
    has_real_bsod_clue: bool,
    has_display_tdr: bool,
    telemetry: &[TelemetrySample],
) -> Option<Incident> {
    let msg = &ev.message;
    let p1 = extract_wer_param(msg, "P1:").unwrap_or_default();
    let retry_note_fa = if retry_count > 1 {
        format!(" ({retry_count} بار بازثبت در صف WER)")
    } else {
        String::new()
    };
    let retry_note_en = if retry_count > 1 {
        format!(" ({retry_count}× queued WER retries)")
    } else {
        String::new()
    };

    let (rule_id, category, severity, hw_pct, title, short_reason, steps, bug_hex) =
        if msg.contains("BlueScreen") {
            let hex = if !p1.is_empty() {
                Some(format!("0x{}", p1.trim_start_matches("0x").to_uppercase()))
            } else {
                None
            };
            let corroborated = has_real_bsod_clue;
            let title = match &hex {
                Some(h) if corroborated => LocalizedText::new(
                    format!("گزارش صفحه‌آبی ویندوز (WER BlueScreen • {h})"),
                    format!("Windows BlueScreen Report (WER • {h})"),
                ),
                Some(h) => LocalizedText::new(
                    format!("گزارش قدیمی در صف WER (BlueScreen • {h})"),
                    format!("Queued Old WER Report (BlueScreen • {h})"),
                ),
                None => LocalizedText::new(
                    "گزارش صفحه‌آبی ویندوز (WER BlueScreen)",
                    "Windows BlueScreen Report (WER)",
                ),
            };
            let reason = if corroborated {
                LocalizedText::new(
                    format!("ویندوز یک گزارش صفحه‌آبی (BSOD) ثبت کرده است{retry_note_fa}."),
                    format!("Windows logged a kernel BlueScreen report{retry_note_en}."),
                )
            } else {
                LocalizedText::new(
                    format!("این گزارش قدیمی در صف ارسال ویندوز باقی مانده و همراه با کرش یا Minidump جدید (KP41) نیست{retry_note_fa}."),
                    format!("Stale queued WER report — no matching Kernel-Power 41 or Minidump in the past 30 days{retry_note_en}."),
                )
            };
            (
                format!("WIN-WER-BSOD-{}", p1),
                Category::Driver,
                if corroborated { Severity::Critical } else { Severity::Warning },
                40u8,
                title,
                reason,
                vec![
                    LocalizedText::new("اگر این خطا جدید نیست، می‌توانید با «برطرف کردن خودکار» آن را از لیست فعال آرشیو کنید.", "If this is an old queued report, archive it safely via Auto-Fix."),
                    LocalizedText::new("اگر تکرار واقعی داشت، تست RAM و سلامت SSD را بررسی کنید.", "If real BSODs recur, run Windows Memory Diagnostic and check SSD health."),
                ],
                hex,
            )
        } else if msg.contains("LiveKernelEvent") {
            let code = if !p1.is_empty() { format!("Code {p1}") } else { "Hardware/Driver".to_string() };
            let is_gpu = p1.eq_ignore_ascii_case("141")
                || p1.eq_ignore_ascii_case("117")
                || p1.eq_ignore_ascii_case("193")
                || p1.eq_ignore_ascii_case("1a8")
                || p1.eq_ignore_ascii_case("1b8");
            let corroborated = has_display_tdr || has_real_bsod_clue;
            let sev = if corroborated && !is_gpu {
                Severity::Critical
            } else {
                Severity::Warning
            };
            let reason = if corroborated {
                LocalizedText::new(
                    format!("ویندوز یک هنگ/تایم‌اوت هسته یا درایور گرافیک را ثبت کرده است{retry_note_fa}."),
                    format!("Windows logged a live kernel/GPU timeout{retry_note_en}."),
                )
            } else {
                LocalizedText::new(
                    format!("گزارش صف قدیمی LiveKernelEvent (اغلب مربوط به Sleep/قطع و وصل مانیتور){retry_note_fa}."),
                    format!("Queued LiveKernelEvent report (often benign standby/display toggle){retry_note_en}."),
                )
            };
            (
                format!("WIN-WER-LKE-{}", p1),
                if is_gpu { Category::Driver } else { Category::Hardware },
                sev,
                if is_gpu { 20u8 } else { 50u8 },
                LocalizedText::new(
                    format!("توقف/بازیابی هسته یا گرافیک (LiveKernelEvent • {code})"),
                    format!("Kernel / GPU Stall Event (LiveKernelEvent • {code})"),
                ),
                reason,
                vec![
                    LocalizedText::new("درایور گرافیک/چیپست را در صورت مشاهده پرش تصویر یا هنگ واقعی به‌روز کنید.", "Update GPU/chipset drivers only if you experience actual screen freezes."),
                    LocalizedText::new("دمای GPU و بار سیستم را در تب پایش زنده بررسی کنید.", "Monitor GPU temperature and system load in the Live Monitor tab."),
                ],
                if !p1.is_empty() { Some(format!("LKE-{p1}")) } else { None },
            )
        } else if msg.contains("AppTermFailureEvent") {
            let is_empty = p1.is_empty();
            let app_label = if is_empty { "WER Queue".into() } else { p1.clone() };
            (
                if is_empty { "WIN-WER-APPTERM-QUEUE".into() } else { format!("WIN-WER-APPTERM-{app_label}") },
                Category::Software,
                if is_empty { Severity::Info } else { Severity::Warning },
                10u8,
                if is_empty {
                    LocalizedText::new(
                        format!("گزارش‌های قدیمی در صف ویندوز ({retry_count} بازثبت بدون نام برنامه)"),
                        format!("Stale WER Queue Entries ({retry_count}× empty retries)"),
                    )
                } else {
                    LocalizedText::new(
                        format!("توقف ناگهانی برنامه ({app_label})"),
                        format!("Unexpected app termination ({app_label})"),
                    )
                },
                if is_empty {
                    LocalizedText::new(
                        "ویندوز در هر بوت گزارش‌های ناقص قدیمی صف WER را بازثبت می‌کند؛ نشانه‌ی کرش جدید سیستم نیست.",
                        "Windows re-logged incomplete queued WER reports — not a fresh system crash.",
                    )
                } else {
                    LocalizedText::new(
                        format!("گزارش AppTermFailureEvent ثبت شد{retry_note_fa}."),
                        format!("AppTermFailureEvent recorded by WER{retry_note_en}."),
                    )
                },
                vec![
                    LocalizedText::new("در صورت تکرار، برنامه نام‌برده را آپدیت یا Repair کنید.", "Update or repair the reported application if this recurs."),
                ],
                None,
            )
        } else {
            return None;
        };

    let other_pct = 100u8.saturating_sub(hw_pct);
    let (primary_pct, split) = if category == Category::Hardware {
        (
            hw_pct,
            vec![
                CategorySplit { category: Category::Hardware, pct: hw_pct },
                CategorySplit { category: Category::Driver, pct: other_pct },
            ],
        )
    } else {
        (
            other_pct,
            vec![
                CategorySplit { category, pct: other_pct },
                CategorySplit { category: Category::Hardware, pct: hw_pct },
            ],
        )
    };

    Some(Incident {
        id: format!("wer-{}-{}", ev.ts_epoch_ms, ev.id),
        ts_epoch_ms: ev.ts_epoch_ms,
        severity,
        category,
        confidence: primary_pct,
        split,
        occurrence_30d: retry_count.max(1),
        rule_id,
        title,
        short_reason,
        story: LocalizedText::new(
            format!("گزارش واقعی Windows Error Reporting{retry_note_fa}: {}", ev.message),
            format!("Real Windows Error Reporting entry{retry_note_en}: {}", ev.message),
        ),
        change_context: LocalizedText::new(
            if retry_count > 1 {
                format!("WER Queue • {retry_count}×")
            } else {
                "Application / WER #1001".to_string()
            },
            if retry_count > 1 {
                format!("WER Queue • {retry_count}×")
            } else {
                "Application / WER #1001".to_string()
            },
        ),
        evidence: vec![LocalizedText::new(
            format!("منبع: Windows Error Reporting • EventID 1001 ({}) • بازثبت: {retry_count} بار", ev.id),
            format!("Source: Windows Error Reporting • EventID 1001 ({}) • retries: {retry_count}", ev.id),
        )],
        fix_steps: steps,
        bugcheck_hex: bug_hex,
        bugcheck_name: None,
        suspect_module: if !p1.is_empty() && p1.contains('.') { Some(p1) } else { None },
        raw_events: vec![ev.clone()],
        dump: None,
        flight_samples: slice_flight_window(telemetry, ev.ts_epoch_ms),
    })
}

fn build_scm_incident(ev: &RawEvent) -> Incident {
    Incident {
        id: format!("scm-{}-{}", ev.event_id, ev.id),
        ts_epoch_ms: ev.ts_epoch_ms,
        severity: Severity::Warning,
        category: Category::Software,
        confidence: 78,
        split: vec![
            CategorySplit { category: Category::Software, pct: 78 },
            CategorySplit { category: Category::Driver, pct: 22 },
        ],
        occurrence_30d: 1,
        rule_id: format!("WIN-SCM-{}", ev.event_id),
        title: LocalizedText::new(
            format!("خطای سرویس ویندوز (SCM #{})", ev.event_id),
            format!("Windows Service Failure (SCM #{})", ev.event_id),
        ),
        short_reason: LocalizedText::new(
            "یکی از سرویس‌های ویندوز در اجرا یا ادامه کار متوقف شد.",
            "A Windows service failed to start or terminated unexpectedly.",
        ),
        story: LocalizedText::new(ev.message.clone(), ev.message.clone()),
        change_context: LocalizedText::new("Service Control Manager", "Service Control Manager"),
        evidence: vec![LocalizedText::new(
            format!("EventID {} • Service Control Manager", ev.event_id),
            format!("EventID {} • Service Control Manager", ev.event_id),
        )],
        fix_steps: vec![LocalizedText::new(
            "نام سرویس داخل پیام را بررسی کنید و در صورت تکرار برنامه مرتبط را Repair یا آپدیت کنید.",
            "Check the service name in the message and repair/update its parent app if recurring.",
        )],
        bugcheck_hex: None,
        bugcheck_name: None,
        suspect_module: extract_module_hint(&ev.message),
        raw_events: vec![ev.clone()],
        dump: None,
        flight_samples: Vec::new(),
    }
}

fn build_oom_incident(ev: &RawEvent) -> Incident {
    Incident {
        id: format!("oom-{}", ev.id),
        ts_epoch_ms: ev.ts_epoch_ms,
        severity: Severity::Critical,
        category: Category::Software,
        confidence: 84,
        split: vec![
            CategorySplit { category: Category::Software, pct: 84 },
            CategorySplit { category: Category::Hardware, pct: 16 },
        ],
        occurrence_30d: 1,
        rule_id: "WIN-OOM-2004".to_string(),
        title: LocalizedText::new(
            "هشدار پر شدن کامل حافظه مجازی/RAM (Event 2004)",
            "Low Virtual Memory / RAM Exhaustion (Event 2004)",
        ),
        short_reason: LocalizedText::new(
            "مصرف RAM/Pagefile به سقف رسید و ممکن است باعث فریز یا کرش برنامه‌ها شود.",
            "System memory/pagefile ran low, risking freezes or app crashes.",
        ),
        story: LocalizedText::new(ev.message.clone(), ev.message.clone()),
        change_context: LocalizedText::new("Resource-Exhaustion-Detector", "Resource-Exhaustion-Detector"),
        evidence: vec![LocalizedText::new(ev.message.clone(), ev.message.clone())],
        fix_steps: vec![LocalizedText::new(
            "در تب «پایش زنده»، پروسه‌های پرمصرف رم را بررسی کنید.",
            "Inspect top RAM-consuming processes in the Live Monitor tab.",
        )],
        bugcheck_hex: None,
        bugcheck_name: None,
        suspect_module: extract_module_hint(&ev.message),
        raw_events: vec![ev.clone()],
        dump: None,
        flight_samples: Vec::new(),
    }
}

fn is_crash_related_event(ev: &RawEvent) -> bool {
    let prov = ev.provider.to_lowercase();
    (prov.contains("kernel-power") && ev.event_id == 41)
        || (prov.contains("wer-systemerrorreporting") && ev.event_id == 1001)
        || (prov.contains("eventlog") && ev.event_id == 6008)
        || prov.contains("whea")
        || (prov.contains("display") && ev.event_id == 4101)
}

fn build_dump_incident(
    idx: usize,
    dump: &DumpSummary,
    bundle: &RawCollectionBundle,
    telemetry: &[TelemetrySample],
    consumed: &mut HashMap<String, bool>,
) -> Incident {
    let rule = dump
        .bugcheck_code
        .and_then(|c| BSOD_RULES.iter().find(|r| r.code_num == c));

    let nearby_events: Vec<RawEvent> = bundle
        .events
        .iter()
        .filter(|e| {
            (e.ts_epoch_ms - dump.ts_epoch_ms).abs() <= CORRELATION_WINDOW_MS
                && is_crash_related_event(e)
        })
        .take(12)
        .cloned()
        .collect();
    for ev in &nearby_events {
        consumed.insert(ev.id.clone(), true);
    }

    let nearby_whea = nearby_events
        .iter()
        .any(|e| e.provider.to_lowercase().contains("whea"));
    let recent_update = bundle.updates.iter().find(|u| {
        dump.ts_epoch_ms >= u.installed_at_ms
            && (dump.ts_epoch_ms - u.installed_at_ms) <= CHANGE_WINDOW_MS
    });
    let flight_slice = slice_flight_window(telemetry, dump.ts_epoch_ms);
    let hot_gpu = flight_slice
        .iter()
        .filter_map(|s| s.gpu_temp_c)
        .any(|t| t >= 84.0);

    let (mut hw_pct, primary_cat, rule_id, title, summary, steps) = match rule {
        Some(r) => (
            r.base_hardware_pct,
            r.primary_category,
            format!("WIN-BSOD-{}", r.code.trim_start_matches("0x")),
            r.title.clone(),
            r.summary.clone(),
            r.steps.into_localized(),
        ),
        None => (
            45u8,
            Category::Unknown,
            "WIN-BSOD-GENERIC".to_string(),
            LocalizedText::new(
                "صفحه‌آبی و ری‌استارت ناگهانی (BSOD)",
                "Blue Screen Crash & Unexpected Reboot (BSOD)",
            ),
            LocalizedText::new(
                "ویندوز یک فایل Crash Dump ثبت کرده است ولی کد خطا در دیتابیس آفلاین این نسخه ناشناخته است.",
                "Windows wrote a crash dump, though this specific stop code is not mapped in the bundled DB.",
            ),
            vec![LocalizedText::new(
                "کد BugCheck و نام ماژول را در نمای تخصصی ببینید.",
                "Inspect the BugCheck code and suspect module in IT/Debug mode.",
            )],
        ),
    };

    if nearby_whea {
        hw_pct = hw_pct.saturating_add(16).min(95);
    }
    if hot_gpu {
        hw_pct = hw_pct.saturating_add(6).min(95);
    }
    if recent_update.is_some() && !nearby_whea && primary_cat != Category::Hardware {
        hw_pct = hw_pct.saturating_sub(10).max(8);
    }

    let final_category = if nearby_whea { Category::Hardware } else { primary_cat };
    let other_pct = 100u8.saturating_sub(hw_pct);
    let (primary_pct, split) = if final_category == Category::Hardware {
        (
            hw_pct,
            vec![
                CategorySplit { category: Category::Hardware, pct: hw_pct },
                CategorySplit { category: Category::Driver, pct: other_pct },
            ],
        )
    } else {
        (
            other_pct,
            vec![
                CategorySplit { category: final_category, pct: other_pct },
                CategorySplit { category: Category::Hardware, pct: hw_pct },
            ],
        )
    };

    let mut evidence = vec![LocalizedText::new(
        format!(
            "فایل Dump خوانده شد: {} ({})",
            dump.bugcheck_hex.as_deref().unwrap_or("نامشخص"),
            dump.suspect_module.as_deref().unwrap_or("بدون نام ماژول قطعی")
        ),
        format!(
            "Dump parsed: {} ({})",
            dump.bugcheck_hex.as_deref().unwrap_or("unknown"),
            dump.suspect_module.as_deref().unwrap_or("no conclusive suspect module")
        ),
    )];
    evidence.push(dump.parse_note.clone());

    let change_context = match recent_update {
        Some(upd) => {
            let hrs = ((dump.ts_epoch_ms - upd.installed_at_ms) / 3_600_000).max(1);
            LocalizedText::new(
                format!("{hrs} ساعت بعد از {}", upd.kb_id),
                format!("{hrs}h after {}", upd.kb_id),
            )
        }
        None => LocalizedText::new("بدون تغییر نرم‌افزاری نزدیک", "No nearby update detected"),
    };

    Incident {
        id: format!("dmp-{}-{idx}", dump.ts_epoch_ms),
        ts_epoch_ms: dump.ts_epoch_ms,
        severity: Severity::Critical,
        category: final_category,
        confidence: primary_pct,
        split,
        occurrence_30d: 1,
        rule_id,
        title,
        short_reason: summary.clone(),
        story: summary,
        change_context,
        evidence,
        fix_steps: steps,
        bugcheck_hex: dump.bugcheck_hex.clone(),
        bugcheck_name: dump.bugcheck_name.clone(),
        suspect_module: dump.suspect_module.clone(),
        raw_events: nearby_events,
        dump: Some(dump.clone()),
        flight_samples: flight_slice,
    }
}

fn build_event_incident(
    ev: &RawEvent,
    rule: &CorrelationRule,
    bundle: &RawCollectionBundle,
    telemetry: &[TelemetrySample],
    consumed: &mut HashMap<String, bool>,
) -> Incident {
    consumed.insert(ev.id.clone(), true);
    let nearby: Vec<RawEvent> = bundle
        .events
        .iter()
        .filter(|other| {
            other.id != ev.id
                && (other.ts_epoch_ms - ev.ts_epoch_ms).abs() <= CORRELATION_WINDOW_MS
                && is_crash_related_event(other)
        })
        .take(6)
        .cloned()
        .collect();
    let flight_slice = slice_flight_window(telemetry, ev.ts_epoch_ms);
    let other_pct = 100u8.saturating_sub(rule.hardware_pct);
    let (primary_pct, split) = if rule.category == Category::Hardware {
        (
            rule.hardware_pct,
            vec![
                CategorySplit { category: Category::Hardware, pct: rule.hardware_pct },
                CategorySplit { category: rule.secondary_category, pct: other_pct },
            ],
        )
    } else {
        (
            other_pct,
            vec![
                CategorySplit { category: rule.category, pct: other_pct },
                CategorySplit { category: rule.secondary_category, pct: rule.hardware_pct },
            ],
        )
    };

    // Enrich AppCrash / AppHang titles with the REAL crashing app name (e.g. "Check.exe").
    let app_name = extract_faulting_app(&ev.message);
    let (title, short_reason) = if let Some(app) = &app_name {
        (
            LocalizedText::new(
                format!("{} • {}", rule.title.fa, app),
                format!("{} • {}", rule.title.en, app),
            ),
            LocalizedText::new(
                format!("برنامه {app} خطا داد. {}", rule.summary.fa),
                format!("{app} faulted. {}", rule.summary.en),
            ),
        )
    } else {
        (rule.title.clone(), rule.summary.clone())
    };

    let story = if !ev.message.trim().is_empty() {
        LocalizedText::new(
            format!("{}\nپیام ویندوز: {}", rule.summary.fa, ev.message.trim()),
            format!("{}\nWindows message: {}", rule.summary.en, ev.message.trim()),
        )
    } else {
        rule.summary.clone()
    };

    let mut raw_events = vec![ev.clone()];
    raw_events.extend(nearby);

    let evidence = vec![
        LocalizedText::new(
            format!("منبع: {} • EventID {}", ev.provider, ev.event_id),
            format!("Source: {} • EventID {}", ev.provider, ev.event_id),
        ),
        LocalizedText::new(
            if flight_slice.is_empty() {
                "داده Flight Recorder برای این بازه زمانی موجود نبود.".to_string()
            } else {
                format!("{} نمونه Flight Recorder قبل از حادثه ضمیمه شد.", flight_slice.len())
            },
            if flight_slice.is_empty() {
                "No Flight Recorder samples were recorded for this window.".to_string()
            } else {
                format!("{} pre-crash Flight Recorder samples attached.", flight_slice.len())
            },
        ),
    ];

    Incident {
        id: format!("ev-{}-{}-{}", ev.event_id, ev.ts_epoch_ms, ev.id),
        ts_epoch_ms: ev.ts_epoch_ms,
        severity: rule.severity,
        category: rule.category,
        confidence: primary_pct,
        split,
        occurrence_30d: 1,
        rule_id: rule.id.clone(),
        title,
        short_reason,
        story,
        change_context: LocalizedText::new(
            format!("{} • #{}", ev.source, ev.event_id),
            format!("{} • #{}", ev.source, ev.event_id),
        ),
        evidence,
        fix_steps: rule.steps.into_localized(),
        bugcheck_hex: None,
        bugcheck_name: None,
        suspect_module: app_name.or_else(|| extract_module_hint(&ev.message)),
        raw_events,
        dump: None,
        flight_samples: flight_slice,
    }
}

fn find_correlation_rule(ev: &RawEvent) -> Option<&'static CorrelationRule> {
    let prov = ev.provider.to_lowercase();
    CORRELATION_RULES.iter().find(|r| {
        r.event_ids.contains(&ev.event_id)
            && r.providers
                .iter()
                .any(|p| prov.contains(&p.to_lowercase()))
    })
}

fn extract_faulting_app(msg: &str) -> Option<String> {
    let rest = msg.split("Faulting application name:").nth(1)?;
    let app = rest.split(',').next()?.trim();
    if app.is_empty() { None } else { Some(app.to_string()) }
}

fn slice_flight_window(telemetry: &[TelemetrySample], incident_ms: i64) -> Vec<TelemetrySample> {
    let start = incident_ms.saturating_sub(65_000);
    telemetry
        .iter()
        .filter(|s| s.ts_epoch_ms >= start && s.ts_epoch_ms <= incident_ms + 5_000)
        .cloned()
        .collect()
}

fn extract_module_hint(msg: &str) -> Option<String> {
    for raw in msg.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '"' | '\'')) {
        let tok = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '[' | ']'));
        let low = tok.to_lowercase();
        if (low.ends_with(".sys") || low.ends_with(".dll") || low.ends_with(".exe"))
            && !IGNORED_MODULES.iter().any(|g| low == *g)
        {
            return Some(tok.to_string());
        }
    }
    None
}

/// Realistic, recency-weighted 0–100 health score across all 5 dimensions.
/// Deduplicates noisy single-app crashes and distinguishes stale queued WER retries
/// from genuine kernel/hardware emergencies so healthy PCs aren't unfairly scored 55/100.
pub fn compute_health_score(
    incidents: &[Incident],
    disks: &[core_domain::DiskSmartInfo],
    drivers: &[DriverInfo],
    boot_phases: &[core_domain::BootPhase],
    network_events: &[core_domain::NetworkEvent],
    whea_count: u32,
    now_ms: i64,
) -> HealthScore {
    let cutoff_30d = now_ms.saturating_sub(THIRTY_DAYS_MS);
    let cutoff_7d = now_ms.saturating_sub(7 * 86_400_000);
    let cutoff_24h = now_ms.saturating_sub(86_400_000);

    // 1. Real critical kernel/hardware crashes (actual BSOD dumps, KP41, corroborated WER BSOD, OOM, Disk).
    let mut kernel_penalty: i32 = 0;
    let mut stale_wer_penalty: i32 = 0;
    let mut app_latest: HashMap<String, (i64, u32)> = HashMap::new();

    for i in incidents.iter().filter(|i| i.ts_epoch_ms >= cutoff_30d) {
        if i.rule_id.starts_with("WIN-WER-") {
            if i.rule_id == "WIN-WER-APPTERM-QUEUE" {
                continue;
            }
            if i.severity == Severity::Critical {
                let p = if i.ts_epoch_ms >= cutoff_24h { 14 } else if i.ts_epoch_ms >= cutoff_7d { 7 } else { 3 };
                kernel_penalty = (kernel_penalty + p).min(55);
            } else {
                // Stale uncorroborated WER ReportQueue retry — gentle capped hint only.
                stale_wer_penalty = (stale_wer_penalty + 2).min(10);
            }
            continue;
        }
        if i.severity == Severity::Critical {
            let p = if i.ts_epoch_ms >= cutoff_24h { 16 } else if i.ts_epoch_ms >= cutoff_7d { 8 } else { 3 };
            kernel_penalty = (kernel_penalty + p).min(60);
            continue;
        }
        if i.category == Category::Software {
            let key = i
                .suspect_module
                .as_deref()
                .unwrap_or(&i.rule_id)
                .trim()
                .to_lowercase();
            let entry = app_latest.entry(key).or_insert((0, 0));
            entry.1 = entry.1.saturating_add(1);
            if i.ts_epoch_ms > entry.0 {
                entry.0 = i.ts_epoch_ms;
            }
        }
    }

    // Group third-party user-mode app crashes by app name & weight by recency (capped so 1 buggy app
    // never drops a healthy OS into "Unstable").
    let mut app_stab_penalty: i32 = 0;
    let mut app_perf_penalty: i32 = 0;
    for (_app, (latest_ms, cnt)) in app_latest {
        if latest_ms >= cutoff_24h {
            app_stab_penalty += if cnt >= 3 { 7 } else { 4 };
            app_perf_penalty += if cnt >= 3 { 4 } else { 2 };
        } else if latest_ms >= cutoff_7d {
            app_stab_penalty += if cnt >= 3 { 3 } else { 2 };
            app_perf_penalty += if cnt >= 3 { 2 } else { 1 };
        } else {
            app_stab_penalty += 1;
        }
    }
    app_stab_penalty = app_stab_penalty.min(20);
    app_perf_penalty = app_perf_penalty.min(12);

    let stability = (100 - kernel_penalty - stale_wer_penalty - app_stab_penalty).clamp(20, 100) as u8;
    let bad_disks = disks
        .iter()
        .filter(|d| {
            d.health_pct.is_some_and(|h| h < 80)
                || d.media_errors.is_some_and(|e| e > 0)
                || d.temp_c.is_some_and(|t| t >= 65.0)
        })
        .count() as i32;
    let hardware = (100 - (whea_count as i32) * 12 - bad_disks * 20).clamp(15, 100) as u8;

    let err_drivers = drivers.iter().filter(|d| d.has_error).count() as i32;
    // Exclude unknown-signature system drivers and missing (code 28) devices (already penalized via err_drivers).
    let unsigned_penalty = ((drivers
        .iter()
        .filter(|d| !d.is_missing_driver && d.signature_known && !d.is_signed)
        .count() as i32)
        * 3)
        .min(15);
    let linked_drivers = drivers.iter().filter(|d| !d.linked_incident_ids.is_empty()).count() as i32;
    let drivers_score =
        (100 - err_drivers * 15 - linked_drivers * 12 - unsigned_penalty).clamp(25, 100) as u8;

    let boot_sec: f32 = boot_phases.iter().map(|b| b.duration_sec).sum();
    let boot_penalty = if boot_sec > 45.0 { 20 } else if boot_sec > 30.0 { 10 } else if boot_sec > 20.0 { 4 } else { 0 };
    let performance = (100 - boot_penalty - app_perf_penalty).clamp(40, 100) as u8;

    let mut net_penalty: i32 = 0;
    for e in network_events.iter().filter(|e| e.ts_epoch_ms >= cutoff_30d && e.severity != Severity::Info) {
        net_penalty += if e.ts_epoch_ms >= cutoff_24h { 3 } else if e.ts_epoch_ms >= cutoff_7d { 1 } else { 0 };
    }
    let network = (100 - net_penalty.min(35)).clamp(45, 100) as u8;

    let overall_f = stability as f32 * 0.35
        + hardware as f32 * 0.25
        + drivers_score as f32 * 0.15
        + performance as f32 * 0.15
        + network as f32 * 0.10;
    let overall = overall_f.round().clamp(0.0, 100.0) as u8;

    let status = if overall >= 85 {
        LocalizedText::new("وضعیت پایدار و سالم", "Healthy & stable")
    } else if overall >= 65 {
        LocalizedText::new("قابل قبول — موارد جزئی قابل بررسی", "Good — minor items to review")
    } else {
        LocalizedText::new("نیازمند بررسی فوری", "Unstable — check incidents")
    };

    HealthScore {
        overall,
        stability,
        hardware,
        drivers: drivers_score,
        performance,
        network,
        status,
        computed_at_ms: now_ms,
    }
}

fn fallback_system_summary() -> SystemSummary {
    SystemSummary {
        os_name: std::env::consts::OS.to_string(),
        os_version: "unknown".to_string(),
        os_build: "unknown".to_string(),
        hostname: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown-host".into()),
        username: std::env::var("USERNAME").unwrap_or_else(|_| "unknown-user".into()),
        cpu_model: "unknown".to_string(),
        total_ram_gb: 0.0,
        gpu_model: "unknown".to_string(),
        local_ip: None,
        last_boot_ms: 0,
        uptime_sec: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wer_bluescreen_livekernel_and_app_name() {
        let now = 1_000_000_000i64;
        let bundle = RawCollectionBundle {
            collected_at_ms: now,
            events: vec![
                RawEvent {
                    id: "Application-1".into(),
                    source: "Application".into(),
                    provider: "Windows Error Reporting".into(),
                    event_id: 1001,
                    level: Severity::Info,
                    ts_epoch_ms: now - 2_000,
                    message: "Fault bucket , type 0 Event Name: LiveKernelEvent Response: Not available P1: 141 P2: 0".into(),
                    extra: serde_json::Value::Null,
                },
                RawEvent {
                    id: "Application-2".into(),
                    source: "Application".into(),
                    provider: "Windows Error Reporting".into(),
                    event_id: 1001,
                    level: Severity::Info,
                    ts_epoch_ms: now - 3_000,
                    message: "Fault bucket , type 0 Event Name: BlueScreen P1: 116 P2: 0".into(),
                    extra: serde_json::Value::Null,
                },
                RawEvent {
                    id: "Application-3".into(),
                    source: "Application".into(),
                    provider: "Application Error".into(),
                    event_id: 1000,
                    level: Severity::Critical,
                    ts_epoch_ms: now - 4_000,
                    message: "Faulting application name: Check.exe, version: 1.4.6.0, Faulting module name: ntdll.dll".into(),
                    extra: serde_json::Value::Null,
                },
            ],
            ..Default::default()
        };
        let snap = analyze_bundle(bundle, vec![], 0, true, 0, 0);
        assert_eq!(snap.wer_reports_30d, 2);
        assert_eq!(snap.live_kernel_events_30d, 1);
        assert!(snap.incidents.iter().any(|i| i.title.en.contains("LiveKernelEvent")));
        assert!(snap.incidents.iter().any(|i| i.title.en.contains("BlueScreen")));
        assert!(snap.incidents.iter().any(|i| i.title.en.contains("Check.exe")));
    }

    #[test]
    fn dedupes_wer_retries_and_scores_healthy_pc_realistically() {
        let now = 2_000_000_000i64;
        let mut events = Vec::new();
        // Simulate 7 duplicate WER retries of one old BSOD (no KP41 / no Minidump)
        for k in 0..7 {
            events.push(RawEvent {
                id: format!("Application-bsod-{k}"),
                source: "Application".into(),
                provider: "Windows Error Reporting".into(),
                event_id: 1001,
                level: Severity::Info,
                ts_epoch_ms: now - (k * 60_000),
                message: "Event Name: BlueScreen P1: 18b P2: 18c P3: 1013 P4: fffff801e5e65000".into(),
                extra: serde_json::Value::Null,
            });
        }
        // Simulate 4 empty AppTermFailureEvent retries (old "P2:" bug)
        for k in 0..4 {
            events.push(RawEvent {
                id: format!("Application-appterm-{k}"),
                source: "Application".into(),
                provider: "Windows Error Reporting".into(),
                event_id: 1001,
                level: Severity::Info,
                ts_epoch_ms: now - (k * 100),
                message: "Event Name: AppTermFailureEvent Response: Not available Problem signature: P1:  P2:  P3:".into(),
                extra: serde_json::Value::Null,
            });
        }
        // Simulate 8 old crashes of one third-party tool 6 days ago
        for k in 0..8 {
            events.push(RawEvent {
                id: format!("Application-chk-{k}"),
                source: "Application".into(),
                provider: "Application Error".into(),
                event_id: 1000,
                level: Severity::Critical,
                ts_epoch_ms: now - 6 * 86_400_000 - (k * 60_000),
                message: "Faulting application name: Check.exe, version: 1.0, Faulting module name: ntdll.dll".into(),
                extra: serde_json::Value::Null,
            });
        }
        let bundle = RawCollectionBundle {
            collected_at_ms: now,
            events,
            ..Default::default()
        };
        let snap = analyze_bundle(bundle, vec![], 0, true, 0, 0);
        // 1 unique BSOD + 1 collapsed empty AppTerm summary = 2 unique WER entries (not 11!)
        assert_eq!(snap.wer_reports_30d, 2);
        assert!(snap.incidents.iter().any(|i| i.rule_id == "WIN-WER-APPTERM-QUEUE" && i.severity == Severity::Info));
        assert!(!snap.incidents.iter().any(|i| i.rule_id.contains("P2:")));
        // Uncorroborated old BSOD retry is Warning, not Critical, and healthy PC scores >= 88!
        let bsod = snap.incidents.iter().find(|i| i.rule_id == "WIN-WER-BSOD-18b").unwrap();
        assert_eq!(bsod.severity, Severity::Warning);
        assert_eq!(bsod.occurrence_30d, 7);
        assert!(snap.health.overall >= 88, "expected realistic score >= 88, got {}", snap.health.overall);
    }

    #[test]
    fn differentiates_kp41_alone_from_whea() {
        let now = 3_000_000_000i64;
        let bundle = RawCollectionBundle {
            collected_at_ms: now,
            events: vec![
                RawEvent {
                    id: "sys-1".into(),
                    source: "System".into(),
                    provider: "Microsoft-Windows-Kernel-Power".into(),
                    event_id: 41,
                    level: Severity::Critical,
                    ts_epoch_ms: now - 10_000,
                    message: "Unexpected reboot".into(),
                    extra: serde_json::Value::Null,
                },
                RawEvent {
                    id: "sys-2".into(),
                    source: "System".into(),
                    provider: "Microsoft-Windows-WHEA-Logger".into(),
                    event_id: 18,
                    level: Severity::Critical,
                    ts_epoch_ms: now - 12_000,
                    message: "Machine check error".into(),
                    extra: serde_json::Value::Null,
                },
            ],
            ..Default::default()
        };
        let snap = analyze_bundle(bundle, vec![], 0, true, 0, 0);
        assert_eq!(snap.whea_count_30d, 1);
        assert_eq!(snap.kernel_power_41_30d, 1);
        assert!(snap.incidents.iter().any(|i| i.rule_id == "WIN-HW-WHEA-0018"));
        assert!(!snap.incidents.iter().any(|i| i.rule_id == "WIN-PWR-KP41-ALONE"));
    }

    #[test]
    fn matches_ntfs_and_storahci_disk_rules() {
        let now = 4_000_000_000i64;
        let bundle = RawCollectionBundle {
            collected_at_ms: now,
            events: vec![
                RawEvent {
                    id: "d-1".into(),
                    source: "System".into(),
                    provider: "storahci".into(),
                    event_id: 129,
                    level: Severity::Warning,
                    ts_epoch_ms: now - 5_000,
                    message: "Reset to device issued".into(),
                    extra: serde_json::Value::Null,
                },
                RawEvent {
                    id: "d-2".into(),
                    source: "System".into(),
                    provider: "Microsoft-Windows-Ntfs".into(),
                    event_id: 55,
                    level: Severity::Critical,
                    ts_epoch_ms: now - 6_000,
                    message: "File system corruption".into(),
                    extra: serde_json::Value::Null,
                },
            ],
            ..Default::default()
        };
        let snap = analyze_bundle(bundle, vec![], 0, true, 0, 0);
        assert!(snap.incidents.iter().any(|i| i.category == Category::Hardware));
    }

    #[test]
    fn skips_unknown_signature_penalty_and_counts_missing_drivers_as_errors() {
        let now = 5_000_000_000i64;
        let drivers = vec![
            DriverInfo {
                display_name: "System Driver (unmatched)".into(),
                module_name: "sysdrv.sys".into(),
                version: "".into(),
                provider: "Microsoft / OEM".into(),
                driver_date: None,
                installed_at_ms: None,
                is_signed: false,
                status_code: 0,
                has_error: false,
                recently_updated: false,
                linked_incident_ids: vec![],
                state: "running".into(),
                is_missing_driver: false,
                signature_known: false,
            },
            DriverInfo {
                display_name: "Unknown PCI Device".into(),
                module_name: "".into(),
                version: "".into(),
                provider: "Unknown".into(),
                driver_date: None,
                installed_at_ms: None,
                is_signed: false,
                status_code: 28,
                has_error: true,
                recently_updated: false,
                linked_incident_ids: vec![],
                state: "missing".into(),
                is_missing_driver: true,
                signature_known: false,
            },
        ];
        let score = compute_health_score(&[], &[], &drivers, &[], &[], 0, now);
        assert_eq!(score.drivers, 85);
    }
}
