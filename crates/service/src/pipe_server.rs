use crate::ipc_handler;
use ipc::{IpcRequest, IpcResponse, PIPE_NAME};
use platform_windows::WindowsPlatform;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use storage::CrashLensStore;
use tracing::warn;

#[cfg(target_os = "windows")]
pub fn spawn_pipe_server(
    platform: Arc<WindowsPlatform>,
    store: Arc<Mutex<CrashLensStore>>,
    running: Arc<AtomicBool>,
    started_at_ms: i64,
    sampling_interval_ms: Arc<AtomicU32>,
) {
    std::thread::spawn(move || {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::Storage::FileSystem::{
            ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
        };
        use windows_sys::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
            PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        };

        let pipe_w: Vec<u16> = OsStr::new(PIPE_NAME).encode_wide().chain(Some(0)).collect();
        // Restrict ACL to LocalSystem, Administrators, and Interactive Users (no remote/network clients).
        let sddl_w: Vec<u16> = OsStr::new("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)")
            .encode_wide()
            .chain(Some(0))
            .collect();

        let mut sd = std::ptr::null_mut();
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if sd_ok != 0 { sd } else { std::ptr::null_mut() },
            bInheritHandle: 0,
        };

        while running.load(Ordering::Relaxed) {
            let handle = unsafe {
                CreateNamedPipeW(
                    pipe_w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    8,
                    65_536,
                    65_536,
                    1_000,
                    &sa,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                warn!("CreateNamedPipeW failed; retrying in 1s");
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }

            let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
            let is_conn = connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if is_conn && running.load(Ordering::Relaxed) {
                let raw_handle = handle as isize;
                let plat_c = Arc::clone(&platform);
                let store_c = Arc::clone(&store);
                let interval_now = sampling_interval_ms.load(Ordering::Relaxed);
                // Dispatch each client on its own worker thread so a long TriggerScan
                // never blocks Ping or GetLatestSnapshot queries.
                std::thread::spawn(move || {
                    let h = raw_handle as *mut core::ffi::c_void;
                    let mut buf = vec![0u8; 65_536];
                    let mut read_n: u32 = 0;
                    let ok = unsafe {
                        ReadFile(
                            h,
                            buf.as_mut_ptr(),
                            buf.len() as u32,
                            &mut read_n,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok != 0 && read_n > 0 {
                        let resp = match serde_json::from_slice::<IpcRequest>(&buf[..read_n as usize]) {
                            Ok(req) => ipc_handler::handle_request(
                                req,
                                &plat_c,
                                &store_c,
                                started_at_ms,
                                interval_now,
                            ),
                            Err(e) => IpcResponse::Error {
                                message: format!("invalid ipc request: {e}"),
                            },
                        };
                        if let Ok(mut out) = serde_json::to_vec(&resp) {
                            out.push(b'\n');
                            let mut offset = 0usize;
                            while offset < out.len() {
                                let mut written: u32 = 0;
                                let w_ok = unsafe {
                                    WriteFile(
                                        h,
                                        out[offset..].as_ptr(),
                                        (out.len() - offset) as u32,
                                        &mut written,
                                        std::ptr::null_mut(),
                                    )
                                };
                                if w_ok == 0 || written == 0 {
                                    warn!(offset, total = out.len(), "Named pipe WriteFile ended early");
                                    break;
                                }
                                offset += written as usize;
                            }
                        }
                    }
                    unsafe {
                        DisconnectNamedPipe(h);
                        CloseHandle(h);
                    }
                });
            } else {
                unsafe {
                    CloseHandle(handle);
                }
            }
        }

        if sd_ok != 0 && !sd.is_null() {
            unsafe {
                LocalFree(sd);
            }
        }
    });
}

#[cfg(not(target_os = "windows"))]
pub fn spawn_pipe_server(
    _platform: Arc<WindowsPlatform>,
    _store: Arc<Mutex<CrashLensStore>>,
    _running: Arc<AtomicBool>,
    _started_at_ms: i64,
    _sampling_interval_ms: Arc<AtomicU32>,
) {
}
