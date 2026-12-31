use crate::ipc::{RpcRequest, RpcResponse};
use anyhow::{Context, Result, anyhow};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use windows::Win32::System::Pipes::WaitNamedPipeW;
use windows::core::PCWSTR;

/// Ultra-low-latency client for a running `cubit daemon` Named Pipe server.
pub struct PipeClient {
    reader: BufReader<File>,
    writer: BufWriter<File>,
    next_id: AtomicU64,
}

impl PipeClient {
    pub fn connect(pipe_name: &str, timeout_ms: u32) -> Result<Self> {
        let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        let _ = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), timeout_ms) };

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe_name)
            .with_context(|| format!("Failed to connect to Cubit daemon at {pipe_name}"))?;
        let write_file = file.try_clone()?;

        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, file),
            writer: BufWriter::with_capacity(64 * 1024, write_file),
            next_id: AtomicU64::new(1),
        })
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<RpcResponse> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = RpcRequest {
            id,
            method: method.to_string(),
            params,
        };
        serde_json::to_writer(&mut self.writer, &req)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;

        let mut line = String::with_capacity(4096);
        let n = self.reader.read_line(&mut line)?;
        if n == 0 {
            return Err(anyhow!("Cubit daemon closed pipe unexpectedly"));
        }
        let resp: RpcResponse = serde_json::from_str(line.trim())?;
        Ok(resp)
    }
}
