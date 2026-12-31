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
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Security::{
    ACE_REVISION, ACL, AddAccessAllowedAce, GetLengthSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

const PIPE_BUFFER_BYTES: u32 = 256 * 1024;
const ACL_REVISION_NUM: u32 = 2;
const SECURITY_DESCRIPTOR_REVISION_NUM: u32 = 1;

/// Owning wrapper for a current-user-only Windows SECURITY_DESCRIPTOR + ACL so local Named Pipes
/// reject connections from other Windows accounts (paired with `PIPE_REJECT_REMOTE_CLIENTS`).
struct OwnerOnlySecurity {
    _acl_buf: Vec<u8>,
    sd: SECURITY_DESCRIPTOR,
}

impl OwnerOnlySecurity {
    fn new_current_user() -> Result<Self> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
                .map_err(|e| anyhow!("OpenProcessToken failed: {e}"))?;

            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            let mut user_buf = vec![0u8; needed.max(64) as usize];
            let res = GetTokenInformation(
                token,
                TokenUser,
                Some(user_buf.as_mut_ptr() as *mut std::ffi::c_void),
                user_buf.len() as u32,
                &mut needed,
            );
            let _ = CloseHandle(token);
            res.map_err(|e| anyhow!("GetTokenInformation(TokenUser) failed: {e}"))?;

            let token_user = &*(user_buf.as_ptr() as *const TOKEN_USER);
            let sid = token_user.User.Sid;
            let sid_len = GetLengthSid(sid) as usize;
            // ACL header + ACCESS_ALLOWED_ACE header + SID length (+ headroom).
            let acl_size = ((std::mem::size_of::<ACL>() + 16 + sid_len + 15) & !3).max(64);
            let mut acl_buf = vec![0u8; acl_size];
            let acl_ptr = acl_buf.as_mut_ptr() as *mut ACL;
            InitializeAcl(acl_ptr, acl_size as u32, ACE_REVISION(ACL_REVISION_NUM))
                .map_err(|e| anyhow!("InitializeAcl failed: {e}"))?;
            AddAccessAllowedAce(acl_ptr, ACE_REVISION(ACL_REVISION_NUM), FILE_ALL_ACCESS.0, sid)
                .map_err(|e| anyhow!("AddAccessAllowedAce failed: {e}"))?;

            let mut sd = SECURITY_DESCRIPTOR::default();
            let psd = PSECURITY_DESCRIPTOR(&mut sd as *mut SECURITY_DESCRIPTOR as *mut std::ffi::c_void);
            InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION_NUM)
                .map_err(|e| anyhow!("InitializeSecurityDescriptor failed: {e}"))?;
            SetSecurityDescriptorDacl(psd, true, Some(acl_ptr), false)
                .map_err(|e| anyhow!("SetSecurityDescriptorDacl failed: {e}"))?;

            Ok(Self {
                _acl_buf: acl_buf,
                sd,
            })
        }
    }

    fn as_security_attributes(&mut self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: &mut self.sd as *mut SECURITY_DESCRIPTOR as *mut std::ffi::c_void,
            bInheritHandle: false.into(),
        }
    }
}

/// Runs a persistent, multi-client Windows Named Pipe NDJSON server (~50us local RTT),
/// hardened with `PIPE_REJECT_REMOTE_CLIENTS` and a current-user-only DACL.
pub fn run_pipe_server(engine: Arc<CubitEngine>, pipe_name: &str) -> Result<()> {
    let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut owner_sec = match OwnerOnlySecurity::new_current_user() {
        Ok(s) => Some(s),
        Err(e) => {
            warn!("Could not build current-user pipe DACL ({e}); falling back to default DACL with PIPE_REJECT_REMOTE_CLIENTS");
            None
        }
    };
    info!("Cubit Named Pipe daemon listening on {}", pipe_name);

    loop {
        let mut sa = owner_sec.as_mut().map(|s| s.as_security_attributes());
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                sa.as_mut().map(|p| p as *const SECURITY_ATTRIBUTES),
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
