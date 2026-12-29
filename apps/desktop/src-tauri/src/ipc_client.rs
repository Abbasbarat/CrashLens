use ipc::{IpcRequest, IpcResponse, PIPE_NAME};
use std::fs::OpenOptions;
use std::io::{Read, Write};

/// Sends a single read-only request to `crashlens-svc` over the local Windows Named Pipe.
/// Returns `None` cleanly if the service is stopped or not yet installed (fixing B5).
pub fn send_request(req: &IpcRequest) -> Option<IpcResponse> {
    #[cfg(target_os = "windows")]
    {
        let mut pipe = None;
        for _ in 0..3 {
            match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
                Ok(p) => {
                    pipe = Some(p);
                    break;
                }
                Err(e) if e.raw_os_error() == Some(231) => {
                    // ERROR_PIPE_BUSY: brief retry while service finishes previous client.
                    std::thread::sleep(std::time::Duration::from_millis(60));
                }
                Err(_) => return None,
            }
        }
        let mut pipe = pipe?;
        let payload = serde_json::to_vec(req).ok()?;
        pipe.write_all(&payload).ok()?;
        let _ = pipe.flush();
        let mut resp_bytes = Vec::new();
        pipe.read_to_end(&mut resp_bytes).ok()?;
        serde_json::from_slice::<IpcResponse>(&resp_bytes).ok()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (req, PIPE_NAME);
        None
    }
}

pub fn is_service_alive() -> bool {
    matches!(send_request(&IpcRequest::Ping), Some(IpcResponse::Pong { .. }))
}
