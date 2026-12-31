use crate::engine::CubitEngine;
use crate::ipc::{RpcRequest, RpcResponse, dispatch_rpc};
use crate::types::elapsed_us;
use anyhow::{Result, anyhow};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::Arc;
use std::thread;
use std::time::Instant;
use tracing::{debug, info, warn};
use windows::Win32::Foundation::{ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::core::PCWSTR;

const PIPE_BUFFER_BYTES: u32 = 256 * 1024;

/// Runs a persistent, multi-client Windows Named Pipe NDJSON server (~50us local RTT).
pub fn run_pipe_server(engine: Arc<CubitEngine>, pipe_name: &str) -> Result<()> {
    let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    info!("Cubit Named Pipe daemon listening on {}", pipe_name);

    loop {
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                None,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(anyhow!(
                "CreateNamedPipeW failed for {}: {}",
                pipe_name,
                std::io::Error::last_os_error()
            ));
        }

        let connected = match unsafe { ConnectNamedPipe(handle, None) } {
            Ok(()) => true,
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => true,
            Err(e) => {
                warn!("ConnectNamedPipe error: {e}");
                unsafe {
                    let _ = windows::Win32::Foundation::CloseHandle(handle);
                }
                false
            }
        };

        if !connected {
            continue;
        }

        let eng = Arc::clone(&engine);
        let raw_handle = handle.0 as usize;
        let _ = thread::Builder::new()
            .name("cubit-pipe-client".into())
            .spawn(move || {
                let file = unsafe { File::from_raw_handle(raw_handle as *mut std::ffi::c_void) };
                if let Err(e) = handle_client(eng, file) {
                    debug!("Pipe client disconnected: {e}");
                }
            });
    }
}

fn handle_client(engine: Arc<CubitEngine>, file: File) -> Result<()> {
    let write_file = file.try_clone()?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut writer = BufWriter::with_capacity(64 * 1024, write_file);
    let mut line = String::with_capacity(4096);

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let t0 = Instant::now();
        let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => match dispatch_rpc(&engine, &req.method, req.params) {
                Ok(val) => RpcResponse {
                    id: req.id,
                    ok: true,
                    result: Some(val),
                    error: None,
                    server_us: elapsed_us(t0),
                },
                Err(e) => RpcResponse {
                    id: req.id,
                    ok: false,
                    result: None,
                    error: Some(e.to_string()),
                    server_us: elapsed_us(t0),
                },
            },
            Err(e) => RpcResponse {
                id: 0,
                ok: false,
                result: None,
                error: Some(format!("Invalid RPC JSON: {e}")),
                server_us: elapsed_us(t0),
            },
        };

        serde_json::to_writer(&mut writer, &resp)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }

    Ok(())
}
