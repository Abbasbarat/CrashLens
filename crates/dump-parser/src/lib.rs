use core_domain::{DumpSummary, LocalizedText};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;
use thiserror::Error;

/// Header read cap so large MEMORY.DMP files are never pulled completely into RAM.
const MAX_READ_BYTES: usize = 2 * 1024 * 1024;

static SYS_MODULE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b([a-z0-9][a-z0-9_-]{2,34}\.sys)\b").unwrap());

const GPU_MODULES: &[&str] = &[
    "nvlddmkm.sys",
    "amdkmdag.sys",
    "amdkmdap.sys",
    "igdkmd64.sys",
    "igdkmdn64.sys",
    "dxgkrnl.sys",
    "dxgmms2.sys",
];

const STORAGE_MODULES: &[&str] = &[
    "stornvme.sys",
    "storahci.sys",
    "iastorac.sys",
    "iastorvd.sys",
    "nvraid.sys",
    "ntfs.sys",
    "partmgr.sys",
];

const NETWORK_MODULES: &[&str] = &[
    "e1dexpress.sys",
    "e2f68.sys",
    "rt640x64.sys",
    "rtwlane.sys",
    "netwtw10.sys",
    "netwtw14.sys",
    "ndis.sys",
];

const GENERIC_OS_MODULES: &[&str] = &[
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "hal.dll",
    "ci.dll",
    "fltmgr.sys",
    "wdf01000.sys",
    "watchdog.sys",
    "acpi.sys",
    "pci.sys",
    "clfs.sys",
    "tm.sys",
];

#[derive(Debug, Error)]
pub enum DumpParseError {
    #[error("failed to open dump file: {0}")]
    Io(#[from] std::io::Error),
    #[error("dump file is too small ({0} bytes)")]
    TooSmall(usize),
}

/// Parses a Windows crash dump file (`PAGEDU64`, `PAGEDUMP`, or `MDMP`)
/// strictly using native Rust binary header parsing without WinDbg or external symbols.
pub fn parse_dump_file(path: impl AsRef<Path>) -> Result<DumpSummary, DumpParseError> {
    let path_ref = path.as_ref();
    let mut file = File::open(path_ref)?;
    let meta = file.metadata()?;
    let size_bytes = meta.len();
    let ts_epoch_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    let to_read = (size_bytes as usize).min(MAX_READ_BYTES);
    let mut buf = vec![0u8; to_read];
    let read_n = file.read(&mut buf)?;
    buf.truncate(read_n);

    let file_name = path_ref
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.dmp".to_string());

    let mut summary = parse_dump_bytes(
        &buf,
        &path_ref.to_string_lossy(),
        &file_name,
        ts_epoch_ms,
        size_bytes,
    )?;

    if summary.bugcheck_code.is_some() && !summary.deep_symbols_available {
        summary.parse_note = LocalizedText::new(
            "هدر Minidump به‌صورت بومی در Rust خوانده شد (بدون WinDbg/Symbols). برای تعیین دقیق ماژول، همبستگی BugCheck و Event Log هم لحاظ شده است.",
            "Minidump header parsed natively in Rust (no WinDbg/symbols). Suspect module selection is scoped to the BugCheck domain to avoid false blame.",
        );
    }
    Ok(summary)
}

/// Pure in-memory parser entry point (easy to unit-test with synthetic headers).
pub fn parse_dump_bytes(
    bytes: &[u8],
    path: &str,
    file_name: &str,
    ts_epoch_ms: i64,
    size_bytes: u64,
) -> Result<DumpSummary, DumpParseError> {
    if bytes.len() < 16 {
        return Err(DumpParseError::TooSmall(bytes.len()));
    }

    let (format, bugcheck_code, params, is_user_mdmp) = if bytes.starts_with(b"PAGEDU64") {
        let code = read_u32_le(bytes, 0x38);
        let p = [
            read_u64_le(bytes, 0x40).map(|v| format!("0x{v:016x}")),
            read_u64_le(bytes, 0x48).map(|v| format!("0x{v:016x}")),
            read_u64_le(bytes, 0x50).map(|v| format!("0x{v:016x}")),
            read_u64_le(bytes, 0x58).map(|v| format!("0x{v:016x}")),
        ];
        ("PAGEDU64".to_string(), code, p, false)
    } else if bytes.starts_with(b"PAGEDUMP") {
        let code = read_u32_le(bytes, 0x38);
        let p = [
            read_u32_le(bytes, 0x3c).map(|v| format!("0x{v:08x}")),
            read_u32_le(bytes, 0x40).map(|v| format!("0x{v:08x}")),
            read_u32_le(bytes, 0x44).map(|v| format!("0x{v:08x}")),
            read_u32_le(bytes, 0x48).map(|v| format!("0x{v:08x}")),
        ];
        ("PAGEDUMP".to_string(), code, p, false)
    } else if bytes.starts_with(b"MDMP") {
        // User-mode MDMP stores NTSTATUS ExceptionCode (e.g. 0xC0000005), NOT a kernel BugCheckCode.
        let (_, p) = parse_mdmp_exception(bytes);
        ("MDMP-USER".to_string(), None, p, true)
    } else {
        ("UNKNOWN".to_string(), None, [None, None, None, None], false)
    };

    let modules = extract_sys_modules(bytes);
    let suspect_module = if is_user_mdmp {
        None
    } else {
        pick_suspect_module(bugcheck_code, &modules)
    };

    let bugcheck_hex = bugcheck_code.map(|c| format!("0x{c:08X}"));
    let bugcheck_name = bugcheck_code
        .and_then(known_bugcheck_name)
        .map(|s| s.to_string());

    let parse_note = if is_user_mdmp {
        LocalizedText::new(
            "فایل Dump از نوع User-Mode (برنامه) است و به‌عنوان BSOD کرنل طبقه‌بندی نمی‌شود.",
            "File is a user-mode application MDMP and is not misclassified as a kernel BSOD.",
        )
    } else if format == "UNKNOWN" {
        LocalizedText::new(
            "فرمت فایل Dump شناسایی نشد؛ تنها نام ماژول‌های احتمالی بررسی شد.",
            "Unrecognized dump signature; scanned conservatively for driver module strings.",
        )
    } else {
        LocalizedText::new(
            "پارسر بومی Rust (بدون وابستگی به WinDbg).",
            "Parsed natively in Rust (zero WinDbg dependency).",
        )
    };

    Ok(DumpSummary {
        path: path.to_string(),
        file_name: file_name.to_string(),
        ts_epoch_ms,
        size_bytes,
        format,
        bugcheck_code,
        bugcheck_hex,
        bugcheck_name,
        params,
        suspect_module,
        loaded_modules: modules,
        parse_note,
        deep_symbols_available: false,
    })
}

fn parse_mdmp_exception(bytes: &[u8]) -> (Option<u32>, [Option<String>; 4]) {
    let stream_count = match read_u32_le(bytes, 8) {
        Some(c) if c <= 256 => c as usize,
        _ => return (None, [None, None, None, None]),
    };
    let dir_rva = match read_u32_le(bytes, 12) {
        Some(r) => r as usize,
        None => return (None, [None, None, None, None]),
    };
    for i in 0..stream_count {
        let Some(entry) = dir_rva.checked_add(i.saturating_mul(12)) else {
            break;
        };
        let Some(rva_off) = entry.checked_add(8) else {
            break;
        };
        let stream_type = read_u32_le(bytes, entry);
        let data_rva = read_u32_le(bytes, rva_off);
        if stream_type == Some(6) {
            if let Some(rva) = data_rva.map(|v| v as usize) {
                let code = rva.checked_add(8).and_then(|o| read_u32_le(bytes, o));
                let addr = rva
                    .checked_add(24)
                    .and_then(|o| read_u64_le(bytes, o))
                    .map(|v| format!("0x{v:016x}"));
                return (code, [addr, None, None, None]);
            }
        }
    }
    (None, [None, None, None, None])
}

/// Scans ASCII and UTF-16LE sequences in the header window for `.sys` driver filenames.
fn extract_sys_modules(bytes: &[u8]) -> Vec<String> {
    let mut set = BTreeSet::new();

    let ascii: String = bytes
        .iter()
        .map(|&b| {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' {
                b as char
            } else {
                ' '
            }
        })
        .collect();
    for cap in SYS_MODULE_RE.captures_iter(&ascii) {
        if let Some(m) = cap.get(1) {
            let low = m.as_str().to_lowercase();
            if is_valid_module_name(&low) {
                set.insert(low);
            }
        }
    }

    let mut utf16_chars = String::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        if pair[1] == 0
            && (pair[0].is_ascii_alphanumeric()
                || pair[0] == b'_'
                || pair[0] == b'-'
                || pair[0] == b'.')
        {
            utf16_chars.push(pair[0] as char);
        } else {
            utf16_chars.push(' ');
        }
    }
    for cap in SYS_MODULE_RE.captures_iter(&utf16_chars) {
        if let Some(m) = cap.get(1) {
            let low = m.as_str().to_lowercase();
            if is_valid_module_name(&low) {
                set.insert(low);
            }
        }
    }

    set.into_iter().take(64).collect()
}

fn is_valid_module_name(name: &str) -> bool {
    name.ends_with(".sys") && name.len() >= 7 && name.chars().any(|c| c.is_ascii_alphabetic())
}

/// Selects a suspect module strictly scoped to the BugCheck domain (fixing B6:
/// we never blame `nvlddmkm.sys` just because an NVIDIA GPU is present on a non-GPU crash).
fn pick_suspect_module(bugcheck_code: Option<u32>, modules: &[String]) -> Option<String> {
    let domain_list: Option<&[&str]> = match bugcheck_code {
        Some(0x00000116) | Some(0x00000117) | Some(0x00000119) => Some(GPU_MODULES),
        Some(0x00000154) | Some(0x0000007A) | Some(0x000000F4) => Some(STORAGE_MODULES),
        Some(0x000000D1) => Some(NETWORK_MODULES),
        // Hardware MCE / RAM errors shouldn't arbitrarily blame a loaded GPU driver.
        Some(0x00000124) | Some(0x0000001A) => return None,
        _ => None,
    };

    if let Some(expected) = domain_list {
        for &cand in expected {
            if let Some(hit) = modules.iter().find(|m| m.eq_ignore_ascii_case(cand)) {
                return Some(hit.clone());
            }
        }
        return None;
    }

    // For generic driver bugchecks without symbols, only return a module if the dump
    // doesn't contain multiple unrelated loaded hardware drivers (avoiding false blame).
    let non_generic: Vec<&String> = modules
        .iter()
        .filter(|m| !GENERIC_OS_MODULES.iter().any(|g| m.eq_ignore_ascii_case(g)))
        .collect();
    if non_generic.len() == 1 {
        Some(non_generic[0].clone())
    } else {
        None
    }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

pub fn known_bugcheck_name(code: u32) -> Option<&'static str> {
    match code {
        0x0000001A => Some("MEMORY_MANAGEMENT"),
        0x0000003B => Some("SYSTEM_SERVICE_EXCEPTION"),
        0x00000050 => Some("PAGE_FAULT_IN_NONPAGED_AREA"),
        0x0000007E => Some("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED"),
        0x0000009F => Some("DRIVER_POWER_STATE_FAILURE"),
        0x000000D1 => Some("DRIVER_IRQL_NOT_LESS_OR_EQUAL"),
        0x000000EF => Some("CRITICAL_PROCESS_DIED"),
        0x00000116 => Some("VIDEO_TDR_FAILURE"),
        0x00000124 => Some("WHEA_UNCORRECTABLE_ERROR"),
        0x00000133 => Some("DPC_WATCHDOG_VIOLATION"),
        0x00000139 => Some("KERNEL_SECURITY_CHECK_FAILURE"),
        0x00000154 => Some("UNEXPECTED_STORE_EXCEPTION"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_video_tdr_and_avoids_false_gpu_blame_on_whea() {
        let mut buf = vec![0u8; 512];
        buf[0..8].copy_from_slice(b"PAGEDU64");
        buf[0x38..0x3C].copy_from_slice(&0x00000116u32.to_le_bytes());
        let mod_name: Vec<u8> = "nvlddmkm.sys"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        buf[200..200 + mod_name.len()].copy_from_slice(&mod_name);
        let stor_name = b"stornvme.sys";
        buf[320..320 + stor_name.len()].copy_from_slice(stor_name);

        let gpu_out = parse_dump_bytes(&buf, "gpu.dmp", "gpu.dmp", 1000, 512).unwrap();
        assert_eq!(gpu_out.suspect_module.as_deref(), Some("nvlddmkm.sys"));

        // Change BugCheck to WHEA 0x124: must NOT blame nvlddmkm.sys just because it is loaded.
        buf[0x38..0x3C].copy_from_slice(&0x00000124u32.to_le_bytes());
        let whea_out = parse_dump_bytes(&buf, "whea.dmp", "whea.dmp", 1000, 512).unwrap();
        assert_eq!(whea_out.suspect_module, None);

        // Change BugCheck to 0x154 storage: must pick stornvme.sys, not nvlddmkm.sys.
        buf[0x38..0x3C].copy_from_slice(&0x00000154u32.to_le_bytes());
        let stor_out = parse_dump_bytes(&buf, "stor.dmp", "stor.dmp", 1000, 512).unwrap();
        assert_eq!(stor_out.suspect_module.as_deref(), Some("stornvme.sys"));
    }

    #[test]
    fn supports_hyphenated_driver_and_user_mdmp() {
        let mut buf = vec![0u8; 256];
        buf[0..4].copy_from_slice(b"MDMP");
        let name = b"my-custom-drv.sys";
        buf[120..120 + name.len()].copy_from_slice(name);

        let out = parse_dump_bytes(&buf, "app.dmp", "app.dmp", 10, 256).unwrap();
        assert_eq!(out.format, "MDMP-USER");
        assert_eq!(out.bugcheck_code, None);
        assert!(out.loaded_modules.contains(&"my-custom-drv.sys".to_string()));
    }

    #[test]
    fn rejects_tiny_file() {
        assert!(parse_dump_bytes(&[1, 2, 3], "a.dmp", "a.dmp", 0, 3).is_err());
    }
}
