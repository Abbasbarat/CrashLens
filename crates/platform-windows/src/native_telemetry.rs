use chrono::Utc;
use core_domain::{LiveTelemetryFrame, ProcessEntry, TelemetrySample};
use std::sync::Mutex;

#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "windows")]
use std::collections::HashSet;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE, RECT};
#[cfg(target_os = "windows")]
use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfTable, MIB_IFTABLE};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterValue,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE, PDH_FMT_DOUBLE,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::SystemInformation::{
    GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Threading::{
    GetSystemTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindow, GetWindowRect, GetWindowThreadProcessId,
    IsHungAppWindow, IsIconic, IsWindowVisible, SendMessageTimeoutW, GW_OWNER, SMTO_ABORTIFHUNG,
    SMTO_BLOCK, WM_NULL,
};

struct CpuPrev {
    idle: u64,
    kernel: u64,
    user: u64,
}

struct NetPrev {
    ts_ms: i64,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[cfg(target_os = "windows")]
struct PdhDisk {
    query: isize,
    counter: isize,
}

#[cfg(target_os = "windows")]
unsafe impl Send for PdhDisk {}

static PREV_CPU: once_cell::sync::Lazy<Mutex<Option<CpuPrev>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(None));
static PREV_NET: once_cell::sync::Lazy<Mutex<Option<NetPrev>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(None));
#[cfg(target_os = "windows")]
static PDH_DISK: once_cell::sync::Lazy<Mutex<Option<PdhDisk>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(None));
static LAST_SLOW_TEMPS: once_cell::sync::Lazy<Mutex<(i64, Option<f32>, Option<f32>)>> =
    once_cell::sync::Lazy::new(|| Mutex::new((0, None, None)));

/// Low-overhead native telemetry snapshot (zero PowerShell / zero console flashes!).
pub fn sample_native_telemetry(sample_interval_ms: u32, is_burst: bool) -> TelemetrySample {
    let now_ms = Utc::now().timestamp_millis();
    let cpu_pct = read_cpu_pct();
    let (ram_pct, _, _) = read_ram_info();
    let disk_queue_pct = read_disk_active_pct();
    let (gpu_load_pct, gpu_temp_c) = read_nvml_gpu();
    let (nvme_temp_c, acpi_temp_c) = read_cached_slow_temps(now_ms);

    TelemetrySample {
        ts_epoch_ms: now_ms,
        cpu_pct,
        ram_pct,
        disk_queue_pct,
        gpu_load_pct,
        gpu_temp_c,
        nvme_temp_c,
        acpi_temp_c,
        sample_interval_ms,
        is_burst,
    }
}

/// Complete real-time 1-second frame pushed continuously to the desktop UI.
pub fn capture_live_frame(sample_interval_ms: u32, is_burst: bool) -> LiveTelemetryFrame {
    let now_ms = Utc::now().timestamp_millis();
    let cpu_pct = read_cpu_pct();
    let (ram_pct, ram_used_gb, ram_total_gb) = read_ram_info();
    let disk_active_pct = read_disk_active_pct();
    let (gpu_load_pct, gpu_temp_c) = read_nvml_gpu();
    let (net_rx_kbps, net_tx_kbps) = read_net_rate_kbps(now_ms);
    let (nvme_temp_c, acpi_temp_c) = read_cached_slow_temps(now_ms);
    let uptime_sec = read_uptime_sec();
    let top_processes = list_top_processes(12);

    LiveTelemetryFrame {
        sample: TelemetrySample {
            ts_epoch_ms: now_ms,
            cpu_pct,
            ram_pct,
            disk_queue_pct: disk_active_pct,
            gpu_load_pct,
            gpu_temp_c,
            nvme_temp_c,
            acpi_temp_c,
            sample_interval_ms,
            is_burst,
        },
        disk_active_pct,
        ram_used_gb,
        ram_total_gb,
        net_rx_kbps,
        net_tx_kbps,
        uptime_sec,
        top_processes,
    }
}

#[cfg(target_os = "windows")]
fn ft_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[cfg(target_os = "windows")]
fn read_cpu_pct() -> f32 {
    let mut idle = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return 0.0;
    }
    let cur = CpuPrev {
        idle: ft_to_u64(idle),
        kernel: ft_to_u64(kernel),
        user: ft_to_u64(user),
    };
    let mut guard = PREV_CPU.lock().unwrap_or_else(|e| e.into_inner());
    let pct = if let Some(prev) = &*guard {
        let d_idle = cur.idle.saturating_sub(prev.idle);
        let d_sys = cur
            .kernel
            .saturating_sub(prev.kernel)
            .saturating_add(cur.user.saturating_sub(prev.user));
        if d_sys > 0 {
            let busy = d_sys.saturating_sub(d_idle);
            ((busy as f64 / d_sys as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        }
    } else {
        0.0
    };
    *guard = Some(cur);
    (pct * 10.0).round() / 10.0
}

#[cfg(not(target_os = "windows"))]
fn read_cpu_pct() -> f32 {
    0.0
}

#[cfg(target_os = "windows")]
fn read_ram_info() -> (f32, f32, f32) {
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        dwMemoryLoad: 0,
        ullTotalPhys: 0,
        ullAvailPhys: 0,
        ullTotalPageFile: 0,
        ullAvailPageFile: 0,
        ullTotalVirtual: 0,
        ullAvailVirtual: 0,
        ullAvailExtendedVirtual: 0,
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) } == 0 {
        return (0.0, 0.0, 0.0);
    }
    let total_gb = mem.ullTotalPhys as f64 / (1024.0 * 1024.0 * 1024.0);
    let used_gb = (mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys)) as f64 / (1024.0 * 1024.0 * 1024.0);
    let pct = if total_gb > 0.0 {
        ((used_gb / total_gb) * 100.0).clamp(0.0, 100.0)
    } else {
        mem.dwMemoryLoad as f64
    };
    (
        (pct * 10.0).round() as f32 / 10.0,
        (used_gb * 10.0).round() as f32 / 10.0,
        (total_gb * 10.0).round() as f32 / 10.0,
    )
}

#[cfg(not(target_os = "windows"))]
fn read_ram_info() -> (f32, f32, f32) {
    (0.0, 0.0, 0.0)
}

#[cfg(target_os = "windows")]
fn read_disk_active_pct() -> f32 {
    let mut guard = PDH_DISK.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        let mut query: isize = 0;
        if unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } == 0 {
            let path: Vec<u16> = "\\PhysicalDisk(_Total)\\% Disk Time\0".encode_utf16().collect();
            let mut counter: isize = 0;
            if unsafe { PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) } == 0 {
                unsafe { PdhCollectQueryData(query) };
                *guard = Some(PdhDisk { query, counter });
                return 0.0;
            }
            unsafe { PdhCloseQuery(query) };
        }
        return 0.0;
    }
    if let Some(pdh) = guard.as_ref() {
        if unsafe { PdhCollectQueryData(pdh.query) } == 0 {
            let mut val = PDH_FMT_COUNTERVALUE {
                CStatus: 0,
                Anonymous: unsafe { std::mem::zeroed() },
            };
            if unsafe {
                PdhGetFormattedCounterValue(pdh.counter, PDH_FMT_DOUBLE, std::ptr::null_mut(), &mut val)
            } == 0 && (val.CStatus == 0 || val.CStatus == 1)
            {
                let d = unsafe { val.Anonymous.doubleValue };
                if d.is_finite() {
                    return (d.clamp(0.0, 100.0) * 10.0).round() as f32 / 10.0;
                }
            }
        }
    }
    0.0
}

#[cfg(not(target_os = "windows"))]
fn read_disk_active_pct() -> f32 {
    0.0
}

#[cfg(target_os = "windows")]
fn read_net_rate_kbps(now_ms: i64) -> (f32, f32) {
    let mut size: u32 = 0;
    unsafe { GetIfTable(std::ptr::null_mut(), &mut size, 0) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return (0.0, 0.0);
    }
    let words = (size as usize).div_ceil(8);
    let mut aligned = vec![0u64; words];
    let mut buf_bytes = (words * 8) as u32;
    let ret = unsafe { GetIfTable(aligned.as_mut_ptr() as *mut MIB_IFTABLE, &mut buf_bytes, 0) };
    if ret != 0 || (buf_bytes as usize) < std::mem::size_of::<u32>() {
        return (0.0, 0.0);
    }
    let table = unsafe { &*(aligned.as_ptr() as *const MIB_IFTABLE) };
    let header_off = std::ptr::addr_of!(table.table) as usize - aligned.as_ptr() as usize;
    let row_sz = std::mem::size_of::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IFROW>();
    let max_rows = (buf_bytes as usize).saturating_sub(header_off) / row_sz;
    let count = (table.dwNumEntries as usize).min(max_rows);
    let first = table.table.as_ptr();
    let mut rx: u64 = 0;
    let mut tx: u64 = 0;
    for i in 0..count {
        let row = unsafe { &*first.add(i) };
        // Exclude software loopback (type 24).
        if row.dwType != 24 {
            rx = rx.saturating_add(row.dwInOctets as u64);
            tx = tx.saturating_add(row.dwOutOctets as u64);
        }
    }
    let mut guard = PREV_NET.lock().unwrap_or_else(|e| e.into_inner());
    let (rx_k, tx_k) = if let Some(prev) = &*guard {
        let dt_s = ((now_ms.saturating_sub(prev.ts_ms)) as f64 / 1000.0).max(0.2);
        // Handle 32-bit MIB_IFROW octet counter wraparound cleanly.
        let d_rx = (rx as u32).wrapping_sub(prev.rx_bytes as u32) as f64 / 1024.0 / dt_s;
        let d_tx = (tx as u32).wrapping_sub(prev.tx_bytes as u32) as f64 / 1024.0 / dt_s;
        (
            ((d_rx.min(10_000_000.0)) * 10.0).round() as f32 / 10.0,
            ((d_tx.min(10_000_000.0)) * 10.0).round() as f32 / 10.0,
        )
    } else {
        (0.0, 0.0)
    };
    *guard = Some(NetPrev {
        ts_ms: now_ms,
        rx_bytes: rx,
        tx_bytes: tx,
    });
    (rx_k, tx_k)
}

#[cfg(not(target_os = "windows"))]
fn read_net_rate_kbps(_now_ms: i64) -> (f32, f32) {
    (0.0, 0.0)
}

#[cfg(target_os = "windows")]
fn read_uptime_sec() -> u64 {
    (unsafe { GetTickCount64() }) / 1000
}

#[cfg(not(target_os = "windows"))]
fn read_uptime_sec() -> u64 {
    0
}

fn is_ignored_window_class(cls: &str) -> bool {
    matches!(
        cls,
        "IME" | "MSCTFIME UI" | "tooltips_class32" | "Shell_TrayWnd" | "Progman" | "WorkerW"
    )
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn collect_hung_pids(hwnd: *mut c_void, lparam: isize) -> i32 {
    // Match Windows Task Manager behavior: ignore hidden/IME/zero-size/owned helper windows
    // (e.g. Windscribe/Qt/Electron leave hidden "Default IME" windows where IsHungAppWindow is true).
    if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 || !GetWindow(hwnd, GW_OWNER).is_null() {
        return 1;
    }
    let mut cls_buf = [0u16; 64];
    let cls_len = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
    if cls_len > 0 {
        let cls = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);
        if is_ignored_window_class(&cls) {
            return 1;
        }
    }
    let mut rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    if GetWindowRect(hwnd, &mut rect) == 0
        || rect.right <= rect.left
        || rect.bottom <= rect.top
    {
        return 1;
    }
    if IsHungAppWindow(hwnd) == 0 {
        return 1;
    }
    // Confirm the window genuinely stopped pumping messages (Default IME passes WM_NULL instantly).
    let mut result: usize = 0;
    let alive = SendMessageTimeoutW(
        hwnd,
        WM_NULL,
        0,
        0,
        SMTO_ABORTIFHUNG | SMTO_BLOCK,
        250,
        &mut result,
    );
    if alive == 0 {
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 {
            let set = &mut *(lparam as *mut HashSet<u32>);
            set.insert(pid);
        }
    }
    1
}

/// Lists top RAM-consuming processes and flags any hung (`Not Responding`) windows natively.
#[cfg(target_os = "windows")]
pub fn list_top_processes(limit: usize) -> Vec<ProcessEntry> {
    let mut hung_pids: HashSet<u32> = HashSet::new();
    unsafe {
        EnumWindows(
            Some(collect_hung_pids),
            (&mut hung_pids as *mut HashSet<u32>) as isize,
        );
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        cntUsage: 0,
        th32ProcessID: 0,
        th32DefaultHeapID: 0,
        th32ModuleID: 0,
        cntThreads: 0,
        th32ParentProcessID: 0,
        pcPriClassBase: 0,
        dwFlags: 0,
        szExeFile: [0; 260],
    };

    let mut procs = Vec::with_capacity(128);
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            if pid != 0 {
                let name_len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
                let mut ram_mb = 0.0f32;
                let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !h.is_null() {
                    let mut pmc = PROCESS_MEMORY_COUNTERS {
                        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                        PageFaultCount: 0,
                        PeakWorkingSetSize: 0,
                        WorkingSetSize: 0,
                        QuotaPeakPagedPoolUsage: 0,
                        QuotaPagedPoolUsage: 0,
                        QuotaPeakNonPagedPoolUsage: 0,
                        QuotaNonPagedPoolUsage: 0,
                        PagefileUsage: 0,
                        PeakPagefileUsage: 0,
                    };
                    if unsafe { GetProcessMemoryInfo(h, &mut pmc, pmc.cb) } != 0 {
                        ram_mb = ((pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)) * 10.0).round() as f32 / 10.0;
                    }
                    unsafe { CloseHandle(h) };
                }
                procs.push(ProcessEntry {
                    pid,
                    name,
                    ram_mb,
                    is_hung: hung_pids.contains(&pid),
                });
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };

    procs.sort_by(|a, b| {
        b.is_hung
            .cmp(&a.is_hung)
            .then_with(|| b.ram_mb.partial_cmp(&a.ram_mb).unwrap_or(std::cmp::Ordering::Equal))
    });
    procs.truncate(limit);
    procs
}

#[cfg(not(target_os = "windows"))]
pub fn list_top_processes(_limit: usize) -> Vec<ProcessEntry> {
    Vec::new()
}

/// Cached dynamic NVML handle (initialized once; avoids init/shutdown churn every second).
#[cfg(target_os = "windows")]
struct NvmlCached {
    _lib: libloading::Library,
    dev: *mut c_void,
    temp_fn: unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32,
    util_fn: Option<unsafe extern "C" fn(*mut c_void, *mut NvmlUtil) -> i32>,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct NvmlUtil {
    gpu: u32,
    memory: u32,
}

#[cfg(target_os = "windows")]
unsafe impl Send for NvmlCached {}

#[cfg(target_os = "windows")]
static NVML_CACHE: once_cell::sync::Lazy<Mutex<Option<Option<NvmlCached>>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(None));

#[cfg(target_os = "windows")]
pub fn read_nvml_gpu() -> (Option<f32>, Option<f32>) {
    type InitFn = unsafe extern "C" fn() -> i32;
    type HandleFn = unsafe extern "C" fn(u32, *mut *mut c_void) -> i32;
    type TempFn = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;
    type UtilFn = unsafe extern "C" fn(*mut c_void, *mut NvmlUtil) -> i32;

    let mut guard = NVML_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        let init_res = (|| -> Option<NvmlCached> {
            let lib = unsafe { libloading::Library::new("nvml.dll").ok()? };
            unsafe {
                let init: libloading::Symbol<InitFn> = lib.get(b"nvmlInit_v2\0").ok()?;
                if init() != 0 {
                    return None;
                }
                let get_handle: libloading::Symbol<HandleFn> =
                    lib.get(b"nvmlDeviceGetHandleByIndex_v2\0").ok()?;
                let mut dev: *mut c_void = std::ptr::null_mut();
                if get_handle(0, &mut dev) != 0 || dev.is_null() {
                    return None;
                }
                let temp_fn: TempFn = *lib.get::<TempFn>(b"nvmlDeviceGetTemperature\0").ok()?;
                let util_fn: Option<UtilFn> = lib
                    .get::<UtilFn>(b"nvmlDeviceGetUtilizationRates\0")
                    .ok()
                    .map(|s| *s);
                Some(NvmlCached {
                    _lib: lib,
                    dev,
                    temp_fn,
                    util_fn,
                })
            }
        })();
        *guard = Some(init_res);
    }

    let Some(Some(nv)) = guard.as_ref() else {
        return (None, None);
    };
    let mut temp_out = None;
    let mut load_out = None;
    unsafe {
        let mut t: u32 = 0;
        if (nv.temp_fn)(nv.dev, 0, &mut t) == 0 && t < 130 {
            temp_out = Some(t as f32);
        }
        if let Some(uf) = nv.util_fn {
            let mut u = NvmlUtil { gpu: 0, memory: 0 };
            if uf(nv.dev, &mut u) == 0 {
                load_out = Some((u.gpu as f32).clamp(0.0, 100.0));
            }
        }
    }
    (load_out, temp_out)
}

#[cfg(not(target_os = "windows"))]
pub fn read_nvml_gpu() -> (Option<f32>, Option<f32>) {
    (None, None)
}

fn read_cached_slow_temps(now_ms: i64) -> (Option<f32>, Option<f32>) {
    let mut guard = LAST_SLOW_TEMPS.lock().unwrap_or_else(|e| e.into_inner());
    if now_ms - guard.0 < 90_000 && guard.0 > 0 {
        return (guard.1, guard.2);
    }
    let acpi = crate::WindowsPlatform::query_acpi_temp();
    let nvme = crate::WindowsPlatform::query_nvme_max_temp();
    *guard = (now_ms, nvme, acpi);
    (nvme, acpi)
}

#[cfg(test)]
mod tests {
    use super::is_ignored_window_class;

    #[test]
    fn ignores_hidden_ime_and_shell_classes() {
        assert!(is_ignored_window_class("IME"));
        assert!(is_ignored_window_class("MSCTFIME UI"));
        assert!(!is_ignored_window_class("Qt6120QWindowIcon"));
    }
}
