//! CrystalDiskInfo-inspired native Windows storage health & SMART diagnostics engine.
//!
//! Uses strictly official Windows APIs (`DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)`
//! for NVMe Health Log Page 0x02, plus `Get-StorageReliabilityCounter` / WMI fallback
//! for SATA/HDD/USB drives) with ZERO third-party kernel drivers (AV & Anti-Cheat safe)
//! and `CREATE_NO_WINDOW (0x0800_0000)` on every subprocess.

use chrono::Utc;
use core_domain::{
    DiskDetail, DiskHealthReport, LargeFileEntry, LocalizedText, PartitionInfo, Severity,
    SmartAttribute,
};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(target_os = "windows")]
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
const PROPERTY_STANDARD_QUERY: u32 = 0;
const PROTOCOL_TYPE_NVME: u32 = 3;
const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
const NVME_LOG_PAGE_HEALTH_INFO: u32 = 0x02;

#[repr(C)]
#[derive(Clone, Copy)]
struct StorageProtocolSpecificData {
    protocol_type: u32,
    data_type: u32,
    protocol_data_request_value: u32,
    protocol_data_request_sub_value: u32,
    protocol_data_offset: u32,
    protocol_data_length: u32,
    fixed_protocol_return_data: u32,
    protocol_data_request_sub_value2: u32,
    protocol_data_request_sub_value3: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NvmeLogQuery {
    property_id: u32,
    query_type: u32,
    protocol_data: StorageProtocolSpecificData,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DecodedNvmeHealth {
    pub critical_warning: u8,
    pub temp_c: Option<f32>,
    pub available_spare_pct: u8,
    pub spare_threshold_pct: u8,
    pub percentage_used: u8,
    pub health_pct: u8,
    pub total_reads_gb: f64,
    pub total_writes_gb: f64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub error_log_entries: u64,
    pub warning_temp_min: u32,
    pub critical_temp_min: u32,
}

fn read_u128_le(buf: &[u8], off: usize) -> u128 {
    let mut bytes = [0u8; 16];
    if let Some(slice) = buf.get(off..off + 16) {
        bytes.copy_from_slice(slice);
    }
    u128::from_le_bytes(bytes)
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    let mut bytes = [0u8; 4];
    if let Some(slice) = buf.get(off..off + 4) {
        bytes.copy_from_slice(slice);
    }
    u32::from_le_bytes(bytes)
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    let mut bytes = [0u8; 2];
    if let Some(slice) = buf.get(off..off + 2) {
        bytes.copy_from_slice(slice);
    }
    u16::from_le_bytes(bytes)
}

/// Decodes a 512-byte NVMe SMART / Health Information Log Page (`0x02`).
pub fn decode_nvme_health_log(buf: &[u8]) -> Option<DecodedNvmeHealth> {
    if buf.len() < 200 {
        return None;
    }
    let critical_warning = buf[0];
    let temp_k = read_u16_le(buf, 1);
    let temp_c = if (200..=420).contains(&temp_k) {
        let c = (temp_k as f32) - 273.15;
        Some((c * 10.0).round() / 10.0)
    } else {
        None
    };
    let available_spare_pct = buf[3].min(100);
    let spare_threshold_pct = buf[4].min(100);
    let percentage_used = buf[5];
    let health_pct = 100u8.saturating_sub(percentage_used.min(100));

    // NVMe spec: each Data Unit = 1000 * 512 bytes = 512,000 bytes.
    let reads_units = read_u128_le(buf, 32) as f64;
    let writes_units = read_u128_le(buf, 48) as f64;
    let total_reads_gb = (reads_units * 512_000.0) / (1024.0 * 1024.0 * 1024.0);
    let total_writes_gb = (writes_units * 512_000.0) / (1024.0 * 1024.0 * 1024.0);

    let power_cycles = read_u128_le(buf, 112).min(u64::MAX as u128) as u64;
    let power_on_hours = read_u128_le(buf, 128).min(u64::MAX as u128) as u64;
    let unsafe_shutdowns = read_u128_le(buf, 144).min(u64::MAX as u128) as u64;
    let media_errors = read_u128_le(buf, 160).min(u64::MAX as u128) as u64;
    let error_log_entries = read_u128_le(buf, 176).min(u64::MAX as u128) as u64;
    let warning_temp_min = read_u32_le(buf, 192);
    let critical_temp_min = read_u32_le(buf, 196);

    Some(DecodedNvmeHealth {
        critical_warning,
        temp_c,
        available_spare_pct,
        spare_threshold_pct,
        percentage_used,
        health_pct,
        total_reads_gb: (total_reads_gb * 10.0).round() / 10.0,
        total_writes_gb: (total_writes_gb * 10.0).round() / 10.0,
        power_cycles,
        power_on_hours,
        unsafe_shutdowns,
        media_errors,
        error_log_entries,
        warning_temp_min,
        critical_temp_min,
    })
}

/// CrystalDiskInfo-aligned Good / Caution / Bad verdict.
pub fn compute_verdict(
    health_pct: Option<u8>,
    temp_c: Option<f32>,
    media_errors: Option<u64>,
    critical_warning: Option<u8>,
    spare_pct: Option<u8>,
    spare_thr: Option<u8>,
) -> String {
    let cw = critical_warning.unwrap_or(0);
    let errs = media_errors.unwrap_or(0);
    let hp = health_pct;
    let temp = temp_c.unwrap_or(0.0);
    let low_spare = match (spare_pct, spare_thr) {
        (Some(s), Some(t)) if t > 0 && s < t => true,
        _ => false,
    };

    if cw != 0 || errs > 10 || hp.is_some_and(|h| h < 10) || low_spare || temp >= 75.0 {
        return "bad".into();
    }
    if errs > 0 || hp.is_some_and(|h| h < 50) || temp >= 65.0 {
        return "caution".into();
    }
    if hp.is_some() || media_errors.is_some() {
        return "good".into();
    }
    "locked".into()
}

fn fmt_tb_or_gb(gb: f64) -> String {
    if gb >= 1024.0 {
        format!("{:.2} TB", gb / 1024.0)
    } else {
        format!("{:.1} GB", gb)
    }
}

fn build_nvme_attributes(nv: &DecodedNvmeHealth) -> Vec<SmartAttribute> {
    let temp_sev = match nv.temp_c {
        Some(t) if t >= 75.0 => Severity::Critical,
        Some(t) if t >= 65.0 => Severity::Warning,
        _ => Severity::Info,
    };
    let spare_sev = if nv.spare_threshold_pct > 0 && nv.available_spare_pct < nv.spare_threshold_pct {
        Severity::Critical
    } else if nv.available_spare_pct <= nv.spare_threshold_pct.saturating_add(5) && nv.spare_threshold_pct > 0 {
        Severity::Warning
    } else {
        Severity::Info
    };
    let err_sev = if nv.media_errors > 10 {
        Severity::Critical
    } else if nv.media_errors > 0 {
        Severity::Warning
    } else {
        Severity::Info
    };
    vec![
        SmartAttribute {
            id_hex: "01".into(),
            name: LocalizedText::new("هشدار بحرانی (Critical Warning)", "Critical Warning"),
            value_display: format!("0x{:02X}", nv.critical_warning),
            raw_value: nv.critical_warning as u64,
            status: if nv.critical_warning != 0 { Severity::Critical } else { Severity::Info },
        },
        SmartAttribute {
            id_hex: "02".into(),
            name: LocalizedText::new("دمای دیسک (Composite Temp)", "Composite Temperature"),
            value_display: nv.temp_c.map(|t| format!("{t:.0} °C")).unwrap_or_else(|| "—".into()),
            raw_value: nv.temp_c.map(|t| t.max(0.0).round() as u64).unwrap_or(0),
            status: temp_sev,
        },
        SmartAttribute {
            id_hex: "03".into(),
            name: LocalizedText::new("ظرفیت یدک در دسترس (Available Spare)", "Available Spare"),
            value_display: format!("{}% (حد: {}%)", nv.available_spare_pct, nv.spare_threshold_pct),
            raw_value: nv.available_spare_pct as u64,
            status: spare_sev,
        },
        SmartAttribute {
            id_hex: "05".into(),
            name: LocalizedText::new("درصد مصرف عمر (Percentage Used)", "Percentage Used"),
            value_display: format!("{}% مصرف‌شده (سلامت {}%)", nv.percentage_used, nv.health_pct),
            raw_value: nv.percentage_used as u64,
            status: if nv.health_pct < 10 { Severity::Critical } else if nv.health_pct < 50 { Severity::Warning } else { Severity::Info },
        },
        SmartAttribute {
            id_hex: "06".into(),
            name: LocalizedText::new("کل داده خوانده‌شده (Total Reads)", "Total Host Reads"),
            value_display: fmt_tb_or_gb(nv.total_reads_gb),
            raw_value: nv.total_reads_gb.round() as u64,
            status: Severity::Info,
        },
        SmartAttribute {
            id_hex: "07".into(),
            name: LocalizedText::new("کل داده نوشته‌شده (Total Writes)", "Total Host Writes"),
            value_display: fmt_tb_or_gb(nv.total_writes_gb),
            raw_value: nv.total_writes_gb.round() as u64,
            status: Severity::Info,
        },
        SmartAttribute {
            id_hex: "0C".into(),
            name: LocalizedText::new("تعداد دفعات روشن شدن (Power Cycles)", "Power Cycles"),
            value_display: format!("{} بار", nv.power_cycles),
            raw_value: nv.power_cycles,
            status: Severity::Info,
        },
        SmartAttribute {
            id_hex: "0D".into(),
            name: LocalizedText::new("ساعت کارکرد (Power-On Hours)", "Power-On Hours"),
            value_display: format!("{} ساعت", nv.power_on_hours),
            raw_value: nv.power_on_hours,
            status: Severity::Info,
        },
        SmartAttribute {
            id_hex: "0E".into(),
            name: LocalizedText::new("خاموشی ناگهانی (Unsafe Shutdowns)", "Unsafe Shutdowns"),
            value_display: format!("{} بار", nv.unsafe_shutdowns),
            raw_value: nv.unsafe_shutdowns,
            status: if nv.unsafe_shutdowns >= 25 { Severity::Warning } else { Severity::Info },
        },
        SmartAttribute {
            id_hex: "0F".into(),
            name: LocalizedText::new("خطاهای داده و رسانه (Media Errors)", "Media & Data Integrity Errors"),
            value_display: format!("{}", nv.media_errors),
            raw_value: nv.media_errors,
            status: err_sev,
        },
        SmartAttribute {
            id_hex: "10".into(),
            name: LocalizedText::new("ورودی‌های گزارش خطا (Error Log)", "Error Info Log Entries"),
            value_display: format!("{}", nv.error_log_entries),
            raw_value: nv.error_log_entries,
            status: if nv.error_log_entries > 0 { Severity::Warning } else { Severity::Info },
        },
    ]
}

#[cfg(target_os = "windows")]
fn is_elevated() -> bool {
    Command::new("net.exe")
        .arg("session")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(not(target_os = "windows"))]
fn is_elevated() -> bool {
    false
}

#[cfg(target_os = "windows")]
fn read_nvme_log_ioctl(device_id: u32) -> Option<DecodedNvmeHealth> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let path_str = format!(r"\\.\PhysicalDrive{device_id}");
    let path_w: Vec<u16> = OsStr::new(&path_str).encode_wide().chain(Some(0)).collect();

    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }

    // Unified in/out buffer per Windows `stornvme.sys` contract (try adapter 49 then device 50).
    let desc_data_size = std::mem::size_of::<StorageProtocolSpecificData>();
    let total_size = 8 + desc_data_size + 512;
    let mut decoded: Option<DecodedNvmeHealth> = None;
    for prop_id in [STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY, 50u32] {
        let mut buf = vec![0u8; total_size];
        let query = NvmeLogQuery {
            property_id: prop_id,
            query_type: PROPERTY_STANDARD_QUERY,
            protocol_data: StorageProtocolSpecificData {
                protocol_type: PROTOCOL_TYPE_NVME,
                data_type: NVME_DATA_TYPE_LOG_PAGE,
                protocol_data_request_value: NVME_LOG_PAGE_HEALTH_INFO,
                protocol_data_request_sub_value: if prop_id == 50 { 0xFFFF_FFFF } else { 0 },
                protocol_data_offset: desc_data_size as u32,
                protocol_data_length: 512,
                fixed_protocol_return_data: 0,
                protocol_data_request_sub_value2: 0,
                protocol_data_request_sub_value3: 0,
                reserved: 0,
            },
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &query as *const _ as *const u8,
                buf.as_mut_ptr(),
                std::mem::size_of::<NvmeLogQuery>(),
            );
        }
        let mut bytes_returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                buf.as_ptr() as *const _,
                buf.len() as u32,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 && (bytes_returned as usize) >= 8 + desc_data_size {
            let ret_off = read_u32_le(&buf, 8 + 16) as usize;
            let ret_len = read_u32_le(&buf, 8 + 20) as usize;
            let abs_off = 8usize.saturating_add(ret_off);
            if ret_len >= 200
                && abs_off.saturating_add(ret_len) <= (bytes_returned as usize).min(buf.len())
            {
                decoded = decode_nvme_health_log(&buf[abs_off..abs_off + ret_len]);
                if decoded.is_some() {
                    break;
                }
            }
        }
    }
    unsafe { CloseHandle(handle) };
    decoded
}

#[cfg(not(target_os = "windows"))]
fn read_nvme_log_ioctl(_device_id: u32) -> Option<DecodedNvmeHealth> {
    None
}

#[cfg(target_os = "windows")]
fn run_ps_json(script: &str) -> Option<serde_json::Value> {
    let wrapped = format!(
        "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; {script}"
    );
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &wrapped,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if txt.is_empty() {
        return None;
    }
    serde_json::from_str(&txt).ok()
}

#[cfg(not(target_os = "windows"))]
fn run_ps_json(_script: &str) -> Option<serde_json::Value> {
    None
}

fn as_vec(v: &serde_json::Value) -> Vec<&serde_json::Value> {
    match v {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Null => Vec::new(),
        other => vec![other],
    }
}

/// Collects full CrystalDiskInfo-inspired disk & partition report.
/// Works non-admin for partitions + disk inventory; reads full NVMe/SATA SMART when elevated!
pub fn collect_disk_health() -> DiskHealthReport {
    let now = Utc::now().timestamp_millis();
    let admin = is_elevated();

    let script = r#"
      $disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
        $rel = $null
        try { $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue } catch {}
        @{
          device_id = [int]$_.DeviceId
          model = [string]$_.FriendlyName
          media_type = [string]$_.MediaType
          bus_type = [string]$_.BusType
          size_gb = [math]::Round($_.Size / 1GB, 1)
          firmware = [string]$_.FirmwareVersion
          serial = [string]$_.SerialNumber
          health_status = [string]$_.HealthStatus
          wear = if ($rel -and $null -ne $rel.Wear) { [int]$rel.Wear } else { $null }
          temp_c = if ($rel -and $rel.Temperature -gt 0) { [double]$rel.Temperature } else { $null }
          read_err = if ($rel -and $null -ne $rel.ReadErrorsUncorrected) { [int64]$rel.ReadErrorsUncorrected } else { $null }
          write_err = if ($rel -and $null -ne $rel.WriteErrorsUncorrected) { [int64]$rel.WriteErrorsUncorrected } else { $null }
          hours = if ($rel -and $rel.PowerOnHours -gt 0) { [int64]$rel.PowerOnHours } else { $null }
          start_stop = if ($rel -and $rel.StartStopCycleCount -gt 0) { [int64]$rel.StartStopCycleCount } else { $null }
        }
      })
      $parts = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object {
        $tot = [double]$_.Size / 1GB
        $free = [double]$_.FreeSpace / 1GB
        $usedPct = if ($tot -gt 0) { (($tot - $free) / $tot) * 100 } else { 0 }
        @{
          letter = [string]$_.DeviceID
          label = [string]$_.VolumeName
          fs = [string]$_.FileSystem
          total_gb = [math]::Round($tot, 1)
          free_gb = [math]::Round($free, 1)
          used_pct = [math]::Round($usedPct, 1)
        }
      })
      @{ disks = $disks; parts = $parts } | ConvertTo-Json -Compress -Depth 4
    "#;

    let mut drives = Vec::new();
    let mut partitions = Vec::new();

    if let Some(val) = run_ps_json(script) {
        for p in as_vec(&val["parts"]) {
            let used_pct = p["used_pct"].as_f64().unwrap_or(0.0) as f32;
            let status = if used_pct >= 95.0 {
                Severity::Critical
            } else if used_pct >= 88.0 {
                Severity::Warning
            } else {
                Severity::Info
            };
            partitions.push(PartitionInfo {
                letter: p["letter"].as_str().unwrap_or("").to_string(),
                label: p["label"].as_str().unwrap_or("").to_string(),
                file_system: p["fs"].as_str().unwrap_or("NTFS").to_string(),
                total_gb: p["total_gb"].as_f64().unwrap_or(0.0) as f32,
                free_gb: p["free_gb"].as_f64().unwrap_or(0.0) as f32,
                used_pct,
                status,
            });
        }

        for d in as_vec(&val["disks"]) {
            let device_id = d["device_id"].as_u64().unwrap_or(0) as u32;
            let bus_type = d["bus_type"].as_str().unwrap_or("Unknown").to_string();
            let model = d["model"].as_str().unwrap_or("Storage Drive").to_string();

            // Prefer native Win32 NVMe Health Log Page 0x02 (exact CrystalDiskInfo data!).
            let nvme_opt = if admin && bus_type.eq_ignore_ascii_case("NVMe") {
                read_nvme_log_ioctl(device_id)
            } else {
                None
            };

            if let Some(nv) = nvme_opt {
                let verdict = compute_verdict(
                    Some(nv.health_pct),
                    nv.temp_c,
                    Some(nv.media_errors),
                    Some(nv.critical_warning),
                    Some(nv.available_spare_pct),
                    Some(nv.spare_threshold_pct),
                );
                let attributes = build_nvme_attributes(&nv);
                drives.push(DiskDetail {
                    device_id,
                    model,
                    media_type: d["media_type"].as_str().unwrap_or("SSD").to_string(),
                    bus_type,
                    size_gb: d["size_gb"].as_f64().unwrap_or(0.0) as f32,
                    firmware: d["firmware"].as_str().unwrap_or("").to_string(),
                    serial: d["serial"].as_str().unwrap_or("").to_string(),
                    verdict,
                    health_pct: Some(nv.health_pct),
                    temp_c: nv.temp_c,
                    available_spare_pct: Some(nv.available_spare_pct),
                    spare_threshold_pct: Some(nv.spare_threshold_pct),
                    power_on_hours: Some(nv.power_on_hours),
                    power_cycles: Some(nv.power_cycles),
                    unsafe_shutdowns: Some(nv.unsafe_shutdowns),
                    total_reads_gb: Some(nv.total_reads_gb),
                    total_writes_gb: Some(nv.total_writes_gb),
                    media_errors: Some(nv.media_errors),
                    error_log_entries: Some(nv.error_log_entries),
                    warning_temp_min: Some(nv.warning_temp_min),
                    critical_temp_min: Some(nv.critical_temp_min),
                    critical_warning: Some(nv.critical_warning),
                    source_note: "NVMe SMART Log Page 0x02 (DeviceIoControl)".into(),
                    needs_admin_for_smart: false,
                    attributes,
                });
                continue;
            }

            // Fallback: Windows StorageReliabilityCounter (SATA / USB / NVMe when IOCTL unavailable)
            let wear = d["wear"].as_u64().map(|w| w.min(100) as u8);
            let health_pct = wear.map(|w| 100u8.saturating_sub(w));
            let temp_c = d["temp_c"].as_f64().map(|t| t as f32);
            let read_err = d["read_err"].as_u64();
            let write_err = d["write_err"].as_u64();
            let media_errors = match (read_err, write_err) {
                (Some(r), Some(w)) => Some(r.saturating_add(w)),
                (Some(r), None) => Some(r),
                (None, Some(w)) => Some(w),
                (None, None) => None,
            };
            let power_on_hours = d["hours"].as_u64();
            let power_cycles = d["start_stop"].as_u64();
            let got_smart = health_pct.is_some() || temp_c.is_some() || power_on_hours.is_some();

            let mut attrs = Vec::new();
            if let Some(hp) = health_pct {
                attrs.push(SmartAttribute {
                    id_hex: "E7".into(),
                    name: LocalizedText::new("سلامت تخمینی دیسک", "Estimated Drive Health"),
                    value_display: format!("{hp}%"),
                    raw_value: hp as u64,
                    status: if hp < 10 { Severity::Critical } else if hp < 50 { Severity::Warning } else { Severity::Info },
                });
            }
            if let Some(t) = temp_c {
                attrs.push(SmartAttribute {
                    id_hex: "C2".into(),
                    name: LocalizedText::new("دمای دیسک", "Temperature"),
                    value_display: format!("{t:.0} °C"),
                    raw_value: t.round() as u64,
                    status: if t >= 75.0 { Severity::Critical } else if t >= 65.0 { Severity::Warning } else { Severity::Info },
                });
            }
            if let Some(h) = power_on_hours {
                attrs.push(SmartAttribute {
                    id_hex: "09".into(),
                    name: LocalizedText::new("ساعت کارکرد", "Power-On Hours"),
                    value_display: format!("{h} ساعت"),
                    raw_value: h,
                    status: Severity::Info,
                });
            }
            if let Some(me) = media_errors {
                attrs.push(SmartAttribute {
                    id_hex: "BB".into(),
                    name: LocalizedText::new("خطاهای خواندن/نوشتن اصلاح‌نشده", "Uncorrectable Errors"),
                    value_display: format!("{me}"),
                    raw_value: me,
                    status: if me > 0 { Severity::Warning } else { Severity::Info },
                });
            }

            let win_healthy = d["health_status"].as_str().unwrap_or("").eq_ignore_ascii_case("Healthy");
            let verdict = if got_smart {
                compute_verdict(health_pct, temp_c, media_errors, None, None, None)
            } else if !win_healthy && !d["health_status"].as_str().unwrap_or("").is_empty() {
                "caution".into()
            } else {
                "locked".into()
            };

            drives.push(DiskDetail {
                device_id,
                model,
                media_type: d["media_type"].as_str().unwrap_or("Unknown").to_string(),
                bus_type,
                size_gb: d["size_gb"].as_f64().unwrap_or(0.0) as f32,
                firmware: d["firmware"].as_str().unwrap_or("").to_string(),
                serial: d["serial"].as_str().unwrap_or("").to_string(),
                verdict,
                health_pct,
                temp_c,
                available_spare_pct: None,
                spare_threshold_pct: None,
                power_on_hours,
                power_cycles,
                unsafe_shutdowns: None,
                total_reads_gb: None,
                total_writes_gb: None,
                media_errors,
                error_log_entries: None,
                warning_temp_min: None,
                critical_temp_min: None,
                critical_warning: None,
                source_note: if got_smart {
                    "Windows StorageReliabilityCounter".into()
                } else {
                    "Needs Admin approval (Allow) to read full SMART / NVMe Log Page 0x02".into()
                },
                needs_admin_for_smart: !got_smart && !admin,
                attributes: attrs,
            });
        }
    }

    DiskHealthReport {
        checked_at_ms: now,
        is_admin: admin,
        used_cache: false,
        drives,
        partitions,
    }
}

/// Read-only analyzer returning up to 15 largest files (>= min_mb) inside the user's
/// Downloads, Desktop, Videos, and Documents folders (never touches Windows system dirs).
pub fn find_large_user_files(min_mb: f64) -> Vec<LargeFileEntry> {
    let mut found: Vec<LargeFileEntry> = Vec::new();
    let min_bytes = (min_mb.max(50.0) * 1024.0 * 1024.0) as u64;
    let Ok(profile) = std::env::var("USERPROFILE") else {
        return found;
    };
    let base = std::path::PathBuf::from(profile);
    let folders = [
        ("Downloads", "Downloads"),
        ("Desktop", "Desktop"),
        ("Videos", "Videos"),
        ("Documents", "Documents"),
    ];
    for (sub, label) in folders {
        let dir = base.join(sub);
        if dir.exists() {
            walk_large_files(&dir, label, min_bytes, 0, 4, &mut found);
        }
    }
    found.sort_by(|a, b| b.size_mb.partial_cmp(&a.size_mb).unwrap_or(std::cmp::Ordering::Equal));
    found.truncate(15);
    found
}

fn walk_large_files(
    dir: &std::path::Path,
    label: &str,
    min_bytes: u64,
    depth: u8,
    max_depth: u8,
    out: &mut Vec<LargeFileEntry>,
) {
    if depth > max_depth || out.len() > 200 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x0400 != 0 {
                continue;
            }
        }
        if meta.is_dir() {
            walk_large_files(&p, label, min_bytes, depth + 1, max_depth, out);
        } else if meta.is_file() && meta.len() >= min_bytes {
            let size_mb = ((meta.len() as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0;
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            out.push(LargeFileEntry {
                path: p.to_string_lossy().to_string(),
                name,
                size_mb,
                folder_label: label.to_string(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_nvme_health_log_page_02() {
        let mut buf = vec![0u8; 512];
        buf[0] = 0; // critical_warning
        buf[1..3].copy_from_slice(&313u16.to_le_bytes()); // 313K = 39.85°C
        buf[3] = 100; // available spare 100%
        buf[4] = 10;  // threshold 10%
        buf[5] = 4;   // percentage used 4% -> 96% health!
        buf[32..48].copy_from_slice(&(10_000_000u128).to_le_bytes()); // reads
        buf[48..64].copy_from_slice(&(20_000_000u128).to_le_bytes()); // writes
        buf[112..128].copy_from_slice(&(512u128).to_le_bytes()); // power cycles
        buf[128..144].copy_from_slice(&(3400u128).to_le_bytes()); // power on hours
        buf[144..160].copy_from_slice(&(12u128).to_le_bytes()); // unsafe shutdowns
        buf[160..176].copy_from_slice(&(0u128).to_le_bytes()); // media errors

        let decoded = decode_nvme_health_log(&buf).unwrap();
        assert_eq!(decoded.health_pct, 96);
        assert!((decoded.temp_c.unwrap() - 39.9).abs() < 0.2);
        assert_eq!(decoded.available_spare_pct, 100);
        assert_eq!(decoded.power_cycles, 512);
        assert_eq!(decoded.power_on_hours, 3400);
        assert_eq!(decoded.unsafe_shutdowns, 12);
        assert_eq!(decoded.media_errors, 0);
        assert!(decoded.total_writes_gb > decoded.total_reads_gb);
        assert_eq!(compute_verdict(Some(96), Some(40.0), Some(0), Some(0), Some(100), Some(10)), "good");
    }

    #[test]
    fn flags_caution_and_bad_verdicts_honestly() {
        assert_eq!(compute_verdict(Some(42), Some(50.0), Some(0), Some(0), Some(100), Some(10)), "caution");
        assert_eq!(compute_verdict(Some(90), Some(68.0), Some(0), Some(0), Some(100), Some(10)), "caution");
        assert_eq!(compute_verdict(Some(8), Some(40.0), Some(0), Some(0), Some(100), Some(10)), "bad");
        assert_eq!(compute_verdict(Some(90), Some(40.0), Some(0), Some(0x04), Some(100), Some(10)), "bad");
    }
}
