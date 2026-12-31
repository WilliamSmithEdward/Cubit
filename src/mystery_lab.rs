use crate::dpi::{init_dpi_awareness, precise_sleep};
use crate::types::{Point, Rect, now_unix_ms};
use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::process::{Command, Stdio};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    BOOL, COLORREF, CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, POINT, RECT,
    WAIT_ABANDONED, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::Graphics::Dwm::{DWMWA_TRANSITIONS_FORCEDISABLED, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, COLOR_WINDOW, ClientToScreen, CreateSolidBrush, DeleteObject, EndPaint, FillRect,
    GetSysColorBrush, HBRUSH, InvalidateRect, PAINTSTRUCT, ScreenToClient, UpdateWindow,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READWRITE, UnmapViewOfFile,
};
use windows::Win32::System::Performance::QueryPerformanceCounter;
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, ReleaseMutex, SetEvent, WaitForSingleObject,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, IsWindowEnabled, ReleaseCapture, SetCapture,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW,
    CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, ES_AUTOHSCROLL, GetClientRect, GetCursorPos, GetMessageW, GetParent,
    GetWindowRect, GetWindowTextW, HMENU, MSG, MoveWindow, PostMessageW, PostQuitMessage,
    RegisterClassW, SW_HIDE, SW_SHOW, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER,
    SendMessageW, SetForegroundWindow, SetTimer, SetWindowPos, SetWindowTextW, ShowWindow,
    TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_TOPALIGN, TrackPopupMenu, TranslateMessage,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_ACTIVATE, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NOTIFY, WM_PAINT, WM_TIMER,
    WM_USER, WNDCLASSW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_EX_TOPMOST,
    WS_OVERLAPPEDWINDOW, WS_POPUP, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::{PCWSTR, s, w};

const MYS_SHM_SIZE: usize = 32_768;

const TIMER_MYS_KILL: usize = 999;
const TIMER_MYS_SYNC: usize = 401;
const TIMER_MYS_CHAOS: usize = 402;
const TIMER_MYS_ANALYZE: usize = 403;
const TIMER_MYS_TOOLTIP_HIDE: usize = 404;
const TIMER_MYS_CLOBBER: usize = 405;
const TIMER_MYS_GDI_LEAK: usize = 406;
const WM_MYS_SPAWN_MODAL: u32 = WM_USER + 410;

const CBS_DROPDOWNLIST_STYLE: u32 = 0x0003;
const CB_ADDSTRING_MSG: u32 = 0x0143;
const CB_GETCURSEL_MSG: u32 = 0x0147;
const CB_SETCURSEL_MSG: u32 = 0x014E;
const CBN_SELCHANGE_NOTIFY: usize = 1;
const EN_CHANGE_NOTIFY: usize = 0x0300;

const TBM_GETPOS_MSG: u32 = 0x0400;
const TBM_SETPOS_MSG: u32 = 0x0405;
const TBM_SETRANGE_MSG: u32 = 0x0406;
const TBS_AUTOTICKS_STYLE: u32 = 0x0001;

const TCM_GETCURSEL_MSG: u32 = 0x130B;
const TCM_INSERTITEMW_MSG: u32 = 0x133E;
const TCIF_TEXT_MASK: u32 = 0x0001;
const TCN_SELCHANGE_CODE: u32 = (-551i32) as u32;

const MF_STRING_FLAG: u32 = 0x0000;
const MF_GRAYED_FLAG: u32 = 0x0001;
const MF_SEPARATOR_FLAG: u32 = 0x0800;

const MODULE_NAMES: &[&str] = &[
    "BillingEngine.bas",
    "SheetSync.cls",
    "TaxCalc.bas",
    "PivotCache.bas",
    "AuthToken.bas",
    "ReportGen.bas",
    "RibbonHooks.bas",
    "QueryRunner.bas",
    "FormHost.frm",
    "DateUtils.bas",
    "JsonParser.bas",
    "AuditLog.bas",
    "ArrayHelpers.bas",
    "ConfigStore.bas",
    "MacroEntry.bas",
    "TestSuite.bas",
];

static INIT_MYS_COMCTL: Once = Once::new();

fn ensure_mys_comctl() {
    INIT_MYS_COMCTL.call_once(|| unsafe {
        if let Ok(hmod) = LoadLibraryW(w!("comctl32.dll")) {
            if let Some(proc) = GetProcAddress(hmod, s!("InitCommonControls")) {
                let init_fn: unsafe extern "system" fn() = std::mem::transmute(proc);
                init_fn();
            }
        }
    });
}

/// Samples genuine live hardware & OS non-deterministic entropy (`QueryPerformanceCounter`,
/// wall-clock nanoseconds, cursor position, PID, and stack ASLR).
fn os_entropy_u64() -> u64 {
    let mut qpc = 0i64;
    let mut cur = POINT::default();
    unsafe {
        let _ = QueryPerformanceCounter(&mut qpc);
        let _ = GetCursorPos(&mut cur);
    }
    let stack_addr = &qpc as *const i64 as usize as u64;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = (qpc as u64)
        ^ nanos.rotate_left(17)
        ^ ((std::process::id() as u64) << 32)
        ^ ((cur.x as u64).wrapping_mul(0x9E37_79B9))
        ^ ((cur.y as u64).wrapping_mul(0x85EB_CA6B))
        ^ stack_addr;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[repr(C)]
struct NmHdr {
    hwnd_from: HWND,
    id_from: usize,
    code: u32,
}

#[repr(C)]
struct TcItemInsertW {
    mask: u32,
    dw_state: u32,
    dw_state_mask: u32,
    psz_text: *mut u16,
    cch_text_max: i32,
    i_image: i32,
    l_param: isize,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_text(h: usize) -> String {
    if h == 0 {
        return String::new();
    }
    let mut b = [0u16; 320];
    let n = unsafe { GetWindowTextW(HWND(h as *mut c_void), &mut b) };
    String::from_utf16_lossy(&b[..n.max(0) as usize])
}

fn set_text_if_changed(h: usize, txt: &str) {
    if h == 0 {
        return;
    }
    if read_text(h) != txt {
        let wbuf = wide(txt);
        unsafe {
            let _ = SetWindowTextW(HWND(h as *mut c_void), PCWSTR(wbuf.as_ptr()));
        }
    }
}

fn set_enabled_if_changed(h: usize, en: bool) {
    if h == 0 {
        return;
    }
    let hwnd = HWND(h as *mut c_void);
    if unsafe { IsWindowEnabled(hwnd) }.as_bool() != en {
        unsafe {
            let _ = EnableWindow(hwnd, en);
        }
    }
}

fn is_checked(h: usize) -> bool {
    if h == 0 {
        return false;
    }
    unsafe { SendMessageW(HWND(h as *mut c_void), BM_GETCHECK, WPARAM(0), LPARAM(0)).0 == 1 }
}

fn hwnd_rect(h: usize) -> Rect {
    if h == 0 {
        return Rect::default();
    }
    let mut r = RECT::default();
    if unsafe { GetWindowRect(HWND(h as *mut c_void), &mut r) }.is_ok() {
        Rect::from_ltrb(r.left, r.top, r.right, r.bottom)
    } else {
        Rect::default()
    }
}

fn disable_dwm(hwnd: HWND) {
    let dis = BOOL(1);
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TRANSITIONS_FORCEDISABLED,
            &dis as *const _ as *const c_void,
            std::mem::size_of::<BOOL>() as u32,
        );
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MysteryBusState {
    pub level: u8,
    pub shutdown: bool,
    pub solved: bool,
    pub bystander_touches: u32,
    pub rpc_busy_rejections: u32,
    pub popups_dismissed: u32,
    pub peers: HashMap<String, (u32, u64)>,

    // Non-deterministically sampled cross-process state machine
    pub host_formula_editing: bool,
    pub host_macros_blocked: bool,
    pub host_bridge_detached: bool,

    pub vbe_in_break_mode: bool,
    pub vim_normal_lock: bool,
    pub analyzer_stale_cache: bool,
    pub required_dialect: String,
    pub current_dialect: String,
    pub required_threads: i32,
    pub current_threads: i32,

    pub faulty_module_idx: usize,
    pub required_fix_snippet: String,
    pub selected_module_idx: usize,
    pub module_sources: Vec<String>,
    pub module_fixed: bool,
    pub attributes_sealed: bool,

    pub need_docking: bool,
    pub required_dock_zone: String,
    pub tests_pane_docked: bool,

    pub editor_rev: u32,
    pub analyzer_synced_rev: u32,
    pub word_symbol_lock_held: bool,
    pub word_auto_clobber_prefs: bool,
    pub word_clobber_count: u32,
    pub renderer_blank_surface: bool,
    pub renderer_gdi_leaking: bool,
    pub renderer_orphan_overlay: bool,
    pub last_test_summary: String,
}

struct MysSharedMem {
    map_handle: HANDLE,
    mtx_handle: HANDLE,
    view: MEMORY_MAPPED_VIEW_ADDRESS,
}

unsafe impl Send for MysSharedMem {}
unsafe impl Sync for MysSharedMem {}

impl MysSharedMem {
    fn open_or_create(name: &str) -> Result<Self> {
        let map_w = wide(&format!("Local\\CubitMysMap_{name}"));
        let mtx_w = wide(&format!("Local\\CubitMysMtx_{name}"));
        unsafe {
            let map_handle = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_READWRITE,
                0,
                MYS_SHM_SIZE as u32,
                PCWSTR(map_w.as_ptr()),
            )?;
            let mtx_handle = CreateMutexW(None, false, PCWSTR(mtx_w.as_ptr())).map_err(|e| {
                let _ = CloseHandle(map_handle);
                anyhow!("CreateMutexW failed: {e}")
            })?;
            let view = MapViewOfFile(map_handle, FILE_MAP_ALL_ACCESS, 0, 0, MYS_SHM_SIZE);
            if view.Value.is_null() {
                let _ = CloseHandle(mtx_handle);
                let _ = CloseHandle(map_handle);
                return Err(anyhow!("MapViewOfFile returned null"));
            }
            Ok(Self {
                map_handle,
                mtx_handle,
                view,
            })
        }
    }

    fn with_lock<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        unsafe {
            let w = WaitForSingleObject(self.mtx_handle, 1500);
            let acq = w == WAIT_OBJECT_0 || w == WAIT_ABANDONED;
            let slice = std::slice::from_raw_parts_mut(self.view.Value as *mut u8, MYS_SHM_SIZE);
            let r = f(slice);
            if acq {
                let _ = ReleaseMutex(self.mtx_handle);
            }
            r
        }
    }

    fn write(&self, st: &MysteryBusState) {
        if let Ok(bytes) = serde_json::to_vec(st) {
            if bytes.len() + 4 <= MYS_SHM_SIZE {
                self.with_lock(|buf| {
                    let n = bytes.len() as u32;
                    buf[..4].copy_from_slice(&n.to_le_bytes());
                    buf[4..4 + bytes.len()].copy_from_slice(&bytes);
                });
            }
        }
    }

    fn read(&self) -> MysteryBusState {
        self.with_lock(|buf| {
            let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if n == 0 || n + 4 > MYS_SHM_SIZE {
                return MysteryBusState::default();
            }
            serde_json::from_slice(&buf[4..4 + n]).unwrap_or_default()
        })
    }

    fn mutate<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut MysteryBusState) -> R,
    {
        self.with_lock(|buf| {
            let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let mut st: MysteryBusState = if n > 0 && n + 4 <= MYS_SHM_SIZE {
                serde_json::from_slice(&buf[4..4 + n]).unwrap_or_default()
            } else {
                MysteryBusState::default()
            };
            let out = f(&mut st);
            if let Ok(bytes) = serde_json::to_vec(&st) {
                if bytes.len() + 4 <= MYS_SHM_SIZE {
                    let len = bytes.len() as u32;
                    buf[..4].copy_from_slice(&len.to_le_bytes());
                    buf[4..4 + bytes.len()].copy_from_slice(&bytes);
                }
            }
            out
        })
    }
}

impl Drop for MysSharedMem {
    fn drop(&mut self) {
        unsafe {
            if !self.view.Value.is_null() {
                let _ = UnmapViewOfFile(self.view);
            }
            if !self.mtx_handle.0.is_null() {
                let _ = CloseHandle(self.mtx_handle);
            }
            if !self.map_handle.0.is_null() {
                let _ = CloseHandle(self.map_handle);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MysteryLaunchInfo {
    pub bus_name: String,
    pub level: u8,
    pub authorized_pids: Vec<u32>,
    pub unauthorized_bystander_pid: u32,
    pub windows: Vec<(String, u32, u64)>,
}

fn open_unfreeze_event(bus_name: &str, initial_signaled: bool) -> Result<HANDLE> {
    let evt_w = wide(&format!("Local\\CubitMysUnfreeze_{bus_name}"));
    unsafe {
        CreateEventW(None, true, initial_signaled, PCWSTR(evt_w.as_ptr()))
            .map_err(|e| anyhow!("CreateEventW failed: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MysteryPublicStatus {
    pub bus_name: String,
    pub level: u8,
    pub solved: bool,
    pub last_test_summary: String,
    pub rpc_busy_rejections: u32,
    pub popups_dismissed: u32,
    pub word_clobber_count: u32,
    pub bystander_touches: u32,
}

/// Spawns a detached, genuinely non-deterministic multi-process IDE + Office mystery session
/// using live OS/hardware entropy (ZERO fixed seeds, ZERO clue banners, ZERO built-in solver!).
pub fn launch_mystery_session(level: u8) -> Result<MysteryLaunchInfo> {
    let level = level.clamp(1, 5);
    let e1 = os_entropy_u64();
    let e2 = os_entropy_u64().rotate_left(29) ^ now_unix_ms();
    let e3 = os_entropy_u64().wrapping_mul(0x9E37_79B9_7F4A_7C15);

    let bus_name = format!("MYS_L{}_{:08X}", level, (e1 as u32) ^ (std::process::id()));
    let shm = MysSharedMem::open_or_create(&bus_name)?;

    // Non-deterministically compose interacting cross-process pathologies!
    let faulty_module_idx = (4 + (e1 as usize) % (MODULE_NAMES.len() - 4)).min(MODULE_NAMES.len() - 1);
    let fix_variants = [
        "'@PredeclaredId = True",
        "'@xlide-test\nPublic Sub VerifySuite()",
        "Option Explicit\nPublic Const API_VER As Long = 2",
        "'@Folder(\"Core.Engine\")\nOption Explicit",
    ];
    let required_fix_snippet = fix_variants[(e2 as usize) % fix_variants.len()].to_string();

    let mut module_sources = Vec::with_capacity(MODULE_NAMES.len());
    for (idx, mname) in MODULE_NAMES.iter().enumerate() {
        if idx == faulty_module_idx {
            module_sources.push(format!(
                "' Module: {mname}\n' BROKEN_BUILD: missing required header/attribute"
            ));
        } else {
            module_sources.push(format!(
                "' Module: {mname}\nOption Explicit\nPublic Sub Healthy_{idx}() : End Sub"
            ));
        }
    }

    let dialects = ["VBA7-x64", "VBA7-Win32", "VB6-Legacy"];
    let required_dialect = dialects[(e3 as usize) % 2].to_string();
    let current_dialect = "VB6-Legacy".to_string();

    let zones = [
        "Compass-East",
        "Compass-South",
        "Compass-West",
        "Compass-North",
    ];
    let required_dock_zone = zones[((e1 >> 13) as usize) % zones.len()].to_string();
    let required_threads = 25 + ((e2 >> 19) % 60) as i32;

    // Level 1: 3 cross-process faults; Level 2: 5 cross-process faults + docking + tooltips;
    // Level 3: full 5-process chaos (Vim normal lock, detached bridge/macros, stale AST cache, docking compass,
    // attribute context-menu seal, stochastic RPC busy drops, and random async popups);
    // Level 4: 6-process multi-host nightmare adding a second concurrent Office host (`Spec.docm - WordHost`)
    // that deadlocks `Xlide Analyzer Service`'s actual Win32 UI thread via a kernel event lock AND silently
    // clobbers shared preferences across processes via split-brain background/focus sync!
    let host_formula_editing = (e1 & 1) == 0 || level >= 2;
    let host_macros_blocked = ((e1 >> 1) & 1) == 1 || level >= 3;
    let host_bridge_detached = level >= 2 && ((e2 & 1) == 1 || level >= 3);
    let vbe_in_break_mode = ((e2 >> 3) & 1) == 1 || level >= 2;
    let vim_normal_lock = level >= 2;
    let analyzer_stale_cache = level >= 2;
    let need_docking = level >= 2;
    let word_symbol_lock_held = level >= 4;
    let word_auto_clobber_prefs = level >= 4;
    let renderer_blank_surface = level >= 5;
    let renderer_gdi_leaking = level >= 5;
    let renderer_orphan_overlay = level >= 5;

    // Pre-create the kernel unfreeze event (unsignaled when WordHost holds the Shared Symbol Lock).
    let unfreeze_evt = open_unfreeze_event(&bus_name, !word_symbol_lock_held)?;

    let init_state = MysteryBusState {
        level,
        shutdown: false,
        solved: false,
        bystander_touches: 0,
        rpc_busy_rejections: 0,
        popups_dismissed: 0,
        peers: HashMap::new(),
        host_formula_editing,
        host_macros_blocked,
        host_bridge_detached,
        vbe_in_break_mode,
        vim_normal_lock,
        analyzer_stale_cache,
        required_dialect: if level >= 3 {
            required_dialect
        } else {
            current_dialect.clone()
        },
        current_dialect,
        required_threads: if level >= 3 { required_threads } else { 20 },
        current_threads: 20,
        faulty_module_idx,
        required_fix_snippet,
        selected_module_idx: 0,
        module_sources,
        module_fixed: false,
        attributes_sealed: level < 3,
        need_docking,
        required_dock_zone,
        tests_pane_docked: !need_docking,
        editor_rev: 1,
        analyzer_synced_rev: if analyzer_stale_cache { 0 } else { 1 },
        word_symbol_lock_held,
        word_auto_clobber_prefs,
        word_clobber_count: 0,
        renderer_blank_surface,
        renderer_gdi_leaking,
        renderer_orphan_overlay,
        last_test_summary: "Tests not run yet".into(),
    };
    shm.write(&init_state);

    let roles: &[&str] = if level >= 5 {
        &[
            "mys_host",
            "mys_vbe",
            "mys_analyzer",
            "mys_prefs",
            "mys_word_host",
            "mys_renderer",
            "mys_bystander",
        ]
    } else if level >= 4 {
        &[
            "mys_host",
            "mys_vbe",
            "mys_analyzer",
            "mys_prefs",
            "mys_word_host",
            "mys_bystander",
        ]
    } else {
        &[
            "mys_host",
            "mys_vbe",
            "mys_analyzer",
            "mys_prefs",
            "mys_bystander",
        ]
    };
    let exe = std::env::current_exe()?;
    for role in roles {
        let _ = Command::new(&exe)
            .args(["mystery-worker", "--bus", &bus_name, "--role", role])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| anyhow!("Failed to spawn mystery-worker '{role}': {e}"))?;
    }

    // Keep `shm` and `unfreeze_evt` open while waiting for all detached OS processes to open handles.
    let dl = Instant::now() + Duration::from_secs(5);
    let mut peers = HashMap::new();
    while Instant::now() < dl {
        let st = shm.read();
        if roles.iter().all(|r| st.peers.contains_key(*r)) {
            peers = st.peers;
            break;
        }
        precise_sleep(Duration::from_millis(10));
    }
    unsafe {
        let _ = CloseHandle(unfreeze_evt);
    }
    if peers.len() < roles.len() {
        shm.mutate(|st| st.shutdown = true);
        if let Ok(ev) = open_unfreeze_event(&bus_name, false) {
            unsafe {
                let _ = SetEvent(ev);
                let _ = CloseHandle(ev);
            }
        }
        return Err(anyhow!("Timed out waiting for mystery worker processes to start"));
    }

    let mut authorized_pids = Vec::new();
    let mut unauthorized_bystander_pid = 0u32;
    let mut windows = Vec::new();
    for role in roles {
        if let Some(&(pid, hwnd)) = peers.get(*role) {
            if *role == "mys_bystander" {
                unauthorized_bystander_pid = pid;
            } else {
                authorized_pids.push(pid);
            }
            windows.push((role.to_string(), pid, hwnd));
        }
    }

    Ok(MysteryLaunchInfo {
        bus_name,
        level,
        authorized_pids,
        unauthorized_bystander_pid,
        windows,
    })
}

pub fn query_mystery_status(bus_name: &str) -> Result<MysteryPublicStatus> {
    let shm = MysSharedMem::open_or_create(bus_name)?;
    let st = shm.read();
    Ok(MysteryPublicStatus {
        bus_name: bus_name.to_string(),
        level: st.level,
        solved: st.solved,
        last_test_summary: st.last_test_summary,
        rpc_busy_rejections: st.rpc_busy_rejections,
        popups_dismissed: st.popups_dismissed,
        word_clobber_count: st.word_clobber_count,
        bystander_touches: st.bystander_touches,
    })
}

pub fn stop_mystery_session(bus_name: &str) -> Result<()> {
    let shm = MysSharedMem::open_or_create(bus_name)?;
    let peers = shm.mutate(|st| {
        st.shutdown = true;
        st.word_symbol_lock_held = false;
        st.peers.clone()
    });
    // Wake any worker whose UI thread is intentionally blocked on the cross-process kernel event.
    if let Ok(ev) = open_unfreeze_event(bus_name, false) {
        unsafe {
            let _ = SetEvent(ev);
            let _ = CloseHandle(ev);
        }
    }
    for (_, (_, hwnd)) in peers {
        if hwnd != 0 {
            unsafe {
                let _ = PostMessageW(HWND(hwnd as *mut c_void), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Detached Mystery OS Process Worker (`cubit mystery-worker`)
// ============================================================================

struct MysScrollChild {
    hwnd: usize,
    x: i32,
    base_y: i32,
    w: i32,
    h: i32,
}

struct MysWorkerRt {
    role: String,
    shm: Arc<MysSharedMem>,
    unfreeze_evt: HANDLE,
    main_hwnd: usize,
    banner_hwnd: usize,
    status_hwnd: usize,
    detail_hwnd: usize,

    btn1_hwnd: usize,
    btn2_hwnd: usize,
    btn3_hwnd: usize,
    chk1_hwnd: usize,
    edit_hwnd: usize,
    suppress_edit_event: bool,
    combo_hwnd: usize,
    dialects: Vec<String>,
    slider_hwnd: usize,

    hover_badge_hwnd: usize,
    tooltip_popup_hwnd: usize,

    tab_hwnd: usize,
    tab_pages: [Vec<usize>; 3],
    scroll_pane_hwnd: usize,
    scroll_y: i32,
    max_scroll_y: i32,
    scroll_children: Vec<MysScrollChild>,
    module_btns: Vec<(usize, usize)>,

    dock_header_hwnd: usize,
    editor_group_hwnd: usize,
    dragging: bool,
    drag_dx: i32,
    drag_dy: i32,
    compass_hwnd: usize,
    compass_zones: Vec<(usize, String)>,
    context_pad_hwnd: usize,
    modal_hwnd: usize,
    pending_analyze_rev: u32,
    blank_surface_hwnd: usize,
    orphan_overlay_hwnd: usize,
    leaked_brushes: Vec<isize>,
}

static MYS_RT: Mutex<Option<MysWorkerRt>> = Mutex::new(None);

unsafe impl Send for MysWorkerRt {}

fn with_mys<F, R>(f: F) -> Option<R>
where
    F: FnOnce(&mut MysWorkerRt) -> R,
{
    MYS_RT.lock().as_mut().map(f)
}

fn create_mc(
    parent: HWND,
    hinst: windows::Win32::Foundation::HMODULE,
    cls: PCWSTR,
    txt: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: usize,
) -> usize {
    let tw = wide(txt);
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            cls,
            PCWSTR(tw.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | style),
            x,
            y,
            w,
            h,
            parent,
            HMENU(id as *mut c_void),
            hinst,
            None,
        )
        .map(|hw| hw.0 as usize)
        .unwrap_or(0)
    }
}

unsafe fn insert_mys_tab(tab_hwnd: HWND, idx: usize, label: &str) {
    let mut wbuf = wide(label);
    let mut item = TcItemInsertW {
        mask: TCIF_TEXT_MASK,
        dw_state: 0,
        dw_state_mask: 0,
        psz_text: wbuf.as_mut_ptr(),
        cch_text_max: wbuf.len() as i32,
        i_image: -1,
        l_param: 0,
    };
    unsafe {
        let _ = SendMessageW(
            tab_hwnd,
            TCM_INSERTITEMW_MSG,
            WPARAM(idx),
            LPARAM(&mut item as *mut _ as isize),
        );
    }
}

pub fn run_mystery_worker(bus_name: &str, role: &str) -> Result<()> {
    init_dpi_awareness();
    ensure_mys_comctl();

    let shm = Arc::new(MysSharedMem::open_or_create(bus_name)?);
    let init = shm.read();
    let unfreeze_evt = open_unfreeze_event(bus_name, !init.word_symbol_lock_held)?;

    unsafe {
        let hinst = GetModuleHandleW(None)?;
        let classes: &[(PCWSTR, unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT)] = &[
            (w!("CubitMysMainClass"), mys_main_proc),
            (w!("CubitMysHoverBadgeClass"), mys_hover_badge_proc),
            (w!("CubitMysScrollClass"), mys_scroll_proc),
            (w!("CubitMysDockHdrClass"), mys_dock_hdr_proc),
            (w!("CubitMysZoneClass"), mys_zone_proc),
            (w!("CubitMysCompassClass"), mys_compass_proc),
            (w!("CubitMysContextClass"), mys_context_proc),
            (w!("CubitMysModalClass"), mys_modal_proc),
            (w!("CubitTooltipPopupClass"), mys_tooltip_proc),
            (w!("CubitOverlayPaneClass"), mys_overlay_pane_proc),
            (w!("CubitBlankSurfaceClass"), mys_blank_surface_proc),
            (w!("CubitMysOrphanOverlayClass"), mys_orphan_overlay_proc),
        ];
        for (cn, pfn) in classes {
            let _ = RegisterClassW(&WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(*pfn),
                hInstance: hinst.into(),
                hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                lpszClassName: *cn,
                ..Default::default()
            });
        }

        let jitter_x = ((os_entropy_u64() % 18) as i32) - 9;
        let jitter_y = ((os_entropy_u64() % 14) as i32) - 7;

        let (title, wx, wy, ww, wh) = match role {
            "mys_host" => ("Book1.xlsm - OfficeHost", 30 + jitter_x, 40 + jitter_y, 455, 260),
            "mys_vbe" => ("Xlide VBIDE - [Book1.xlsm]", 505 + jitter_x, 40 + jitter_y, 675, 470),
            "mys_analyzer" => ("Xlide Analyzer Service", 30 + jitter_x, 315 + jitter_y, 455, 215),
            "mys_word_host" => ("Spec.docm - WordHost", 52 + jitter_x, 485 + jitter_y, 455, 235),
            "mys_prefs" => ("Xlide Object Browser & Preferences", 520 + jitter_x, 525 + jitter_y, 665, 250),
            "mys_renderer" => ("Xlide WebView2 Renderer Host", 1195 + jitter_x, 265 + jitter_y, 470, 355),
            "mys_bystander" => ("Personal Banking - DO NOT TOUCH", 1205, 45, 300, 200),
            _ => return Err(anyhow!("Unknown mystery role '{role}'")),
        };

        let tw = wide(title);
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitMysMainClass"),
            PCWSTR(tw.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            wx.max(10),
            wy.max(10),
            ww,
            wh,
            None,
            None,
            hinst,
            None,
        )?;
        let raw = hwnd.0 as usize;
        let dialects: Vec<String> = ["VB6-Legacy", "VBA7-x64", "VBA7-Win32"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let mut rt = MysWorkerRt {
            role: role.to_string(),
            shm: Arc::clone(&shm),
            unfreeze_evt,
            main_hwnd: raw,
            banner_hwnd: 0,
            status_hwnd: 0,
            detail_hwnd: 0,
            btn1_hwnd: 0,
            btn2_hwnd: 0,
            btn3_hwnd: 0,
            chk1_hwnd: 0,
            edit_hwnd: 0,
            suppress_edit_event: false,
            combo_hwnd: 0,
            dialects: dialects.clone(),
            slider_hwnd: 0,
            hover_badge_hwnd: 0,
            tooltip_popup_hwnd: 0,
            tab_hwnd: 0,
            tab_pages: [Vec::new(), Vec::new(), Vec::new()],
            scroll_pane_hwnd: 0,
            scroll_y: 0,
            max_scroll_y: 0,
            scroll_children: Vec::new(),
            module_btns: Vec::new(),
            dock_header_hwnd: 0,
            editor_group_hwnd: 0,
            dragging: false,
            drag_dx: 0,
            drag_dy: 0,
            compass_hwnd: 0,
            compass_zones: Vec::new(),
            context_pad_hwnd: 0,
            modal_hwnd: 0,
            pending_analyze_rev: 0,
            blank_surface_hwnd: 0,
            orphan_overlay_hwnd: 0,
            leaked_brushes: Vec::new(),
        };

        match role {
            "mys_host" => {
                rt.banner_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Workbook: Book1.xlsm", 0, 14, 10, 415, 22, 1001);
                rt.status_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Host Status: Initializing...", 0, 14, 34, 415, 22, 1002);
                rt.edit_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("EDIT"),
                    "=SUM(Ledger!C2:C99)",
                    WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    14,
                    66,
                    245,
                    28,
                    1003,
                );
                rt.btn1_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Commit Formula", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 270, 64, 150, 32, 1101);
                rt.btn2_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Enable Macros", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 14, 112, 195, 34, 1102);
                rt.btn3_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Re-attach VBE Bridge", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 225, 112, 195, 34, 1103);
            }
            "mys_vbe" => {
                rt.banner_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Active Module: BillingEngine.bas", 0, 14, 10, 410, 22, 2001);
                rt.hover_badge_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("CubitMysHoverBadgeClass"),
                    "[!] Hover Diagnostic Badge",
                    WS_BORDER.0,
                    435,
                    8,
                    210,
                    26,
                    2009,
                );
                rt.status_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "VBE Status: Ready", 0, 14, 38, 630, 22, 2002);
                rt.detail_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Tests: Not run yet", 0, 14, 62, 630, 22, 2003);

                // Toolbar
                rt.btn1_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Reset Debugger", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 14, 90, 165, 32, 2101);
                rt.btn2_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Compile Project", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 190, 90, 165, 32, 2102);
                rt.btn3_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Run @xlide-test", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 366, 90, 185, 32, 2103);

                rt.tab_hwnd = create_mc(hwnd, hinst, w!("SysTabControl32"), "WorkbenchTabs", WS_TABSTOP.0, 14, 132, 630, 30, 2200);
                insert_mys_tab(HWND(rt.tab_hwnd as *mut c_void), 0, "Explorer");
                insert_mys_tab(HWND(rt.tab_hwnd as *mut c_void), 1, "Code");
                insert_mys_tab(HWND(rt.tab_hwnd as *mut c_void), 2, "Docking & Save");

                // Tab 0: Clipped scrollable 16-module Project Explorer
                let pane = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("CubitMysScrollClass"),
                    w!("ProjectExplorerViewport"),
                    WS_CHILD | WS_VISIBLE | WS_BORDER | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | WS_VSCROLL,
                    18,
                    172,
                    580,
                    215,
                    hwnd,
                    HMENU(2300 as *mut c_void),
                    hinst,
                    None,
                )?;
                let pane_raw = pane.0 as usize;
                rt.scroll_pane_hwnd = pane_raw;
                for (i, mname) in MODULE_NAMES.iter().enumerate() {
                    let by = 8 + (i as i32) * 34;
                    let mb = create_mc(
                        pane,
                        hinst,
                        w!("BUTTON"),
                        &format!("Open {mname}"),
                        WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                        14,
                        by,
                        280,
                        28,
                        2400 + i,
                    );
                    rt.scroll_children.push(MysScrollChild {
                        hwnd: mb,
                        x: 14,
                        base_y: by,
                        w: 280,
                        h: 28,
                    });
                    rt.module_btns.push((mb, i));
                }
                rt.max_scroll_y = ((MODULE_NAMES.len() as i32) * 34 + 20 - 215).max(0);

                // Tab 1: Code editor (initially hidden)
                rt.edit_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("EDIT"),
                    &init.module_sources[0],
                    WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    18,
                    182,
                    615,
                    36,
                    2501,
                );
                let _ = ShowWindow(HWND(rt.edit_hwnd as *mut c_void), SW_HIDE);
                let mut tab1_children = vec![rt.edit_hwnd];
                if init.level >= 5 {
                    // Dual-surface sibling Z-order occlusion test (like Monaco WebView2 covering native VBE):
                    // `overlay_pane` is created BEFORE `ghost_btn`, so it is HIGHER in Win32 Z-order!
                    let overlay_pane = create_mc(
                        hwnd,
                        hinst,
                        w!("CubitOverlayPaneClass"),
                        "Monaco Overlay Surface (Top Z)",
                        WS_BORDER.0 | WS_CLIPSIBLINGS.0,
                        18,
                        236,
                        320,
                        56,
                        2502,
                    );
                    let ghost_btn = create_mc(
                        hwnd,
                        hinst,
                        w!("BUTTON"),
                        "Legacy VBE Ghost Button (Occluded)",
                        BS_PUSHBUTTON as u32,
                        26,
                        244,
                        280,
                        36,
                        2503,
                    );
                    let _ = ShowWindow(HWND(overlay_pane as *mut c_void), SW_HIDE);
                    let _ = ShowWindow(HWND(ghost_btn as *mut c_void), SW_HIDE);
                    tab1_children.push(overlay_pane);
                    tab1_children.push(ghost_btn);
                }

                // Tab 2: Docking & Right-Click Save/Attributes Pad (initially hidden)
                rt.dock_header_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("CubitMysDockHdrClass"),
                    "Tests Tool Pane",
                    WS_BORDER.0,
                    18,
                    178,
                    165,
                    44,
                    2601,
                );
                rt.context_pad_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("CubitMysContextClass"),
                    "Project Seal Pad (Right-Click)",
                    WS_BORDER.0,
                    18,
                    242,
                    165,
                    110,
                    2602,
                );
                rt.editor_group_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("CubitMysZoneClass"),
                    "Workbench Dock Region",
                    WS_BORDER.0,
                    205,
                    176,
                    420,
                    225,
                    2603,
                );
                let _ = ShowWindow(HWND(rt.dock_header_hwnd as *mut c_void), SW_HIDE);
                let _ = ShowWindow(HWND(rt.context_pad_hwnd as *mut c_void), SW_HIDE);
                let _ = ShowWindow(HWND(rt.editor_group_hwnd as *mut c_void), SW_HIDE);

                rt.tab_pages = [
                    vec![pane_raw],
                    tab1_children,
                    vec![rt.dock_header_hwnd, rt.context_pad_hwnd, rt.editor_group_hwnd],
                ];
            }
            "mys_analyzer" => {
                rt.banner_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Out-of-Process VBA Analyzer", 0, 14, 10, 415, 22, 3001);
                let init_status = if init.word_symbol_lock_held {
                    "Pipe: DEADLOCKED (Waiting on Shared Symbol Lock in WordHost)"
                } else {
                    "Analyzer: Starting..."
                };
                let init_detail = if init.word_symbol_lock_held {
                    "Diagnostics: UI thread blocked on cross-process Symbol DB mutex"
                } else {
                    "Diagnostics: Scanning..."
                };
                rt.status_hwnd = create_mc(hwnd, hinst, w!("STATIC"), init_status, 0, 14, 36, 415, 22, 3002);
                rt.detail_hwnd = create_mc(hwnd, hinst, w!("STATIC"), init_detail, 0, 14, 62, 415, 24, 3003);
                rt.btn1_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Flush Stale AST Cache", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 14, 106, 210, 36, 3101);
            }
            "mys_word_host" => {
                rt.banner_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Secondary Host: Spec.docm (Shared Add-In Store)", 0, 14, 10, 415, 22, 5001);
                rt.status_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "WordHost: Initializing shared store...", 0, 14, 36, 415, 22, 5002);
                rt.detail_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "SharedStore: Monitoring cross-host preference sync", 0, 14, 60, 415, 22, 5003);
                rt.btn1_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Release Shared Symbol Lock", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 14, 94, 245, 34, 5101);
                rt.chk1_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "Sync Legacy Word Prefs (Auto-Clobber)",
                    WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
                    14,
                    140,
                    310,
                    28,
                    5102,
                );
                if init.word_auto_clobber_prefs {
                    let _ = SendMessageW(HWND(rt.chk1_hwnd as *mut c_void), BM_SETCHECK, WPARAM(1), LPARAM(0));
                }
            }
            "mys_prefs" => {
                rt.banner_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Object Browser & Shared Preferences", 0, 14, 10, 630, 22, 4001);
                rt.status_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Inspector: Loading symbols...", 0, 14, 34, 630, 22, 4002);
                rt.chk1_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "Vim Mode (Normal Key Intercept)",
                    WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
                    14,
                    68,
                    270,
                    28,
                    4101,
                );
                if init.vim_normal_lock {
                    let _ = SendMessageW(HWND(rt.chk1_hwnd as *mut c_void), BM_SETCHECK, WPARAM(1), LPARAM(0));
                }

                rt.combo_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("COMBOBOX"),
                    "CompilerDialectCombo",
                    WS_TABSTOP.0 | WS_VSCROLL.0 | CBS_DROPDOWNLIST_STYLE,
                    305,
                    68,
                    210,
                    180,
                    4102,
                );
                for d in &dialects {
                    let dw = wide(d);
                    let _ = SendMessageW(HWND(rt.combo_hwnd as *mut c_void), CB_ADDSTRING_MSG, WPARAM(0), LPARAM(dw.as_ptr() as isize));
                }
                let _ = SendMessageW(HWND(rt.combo_hwnd as *mut c_void), CB_SETCURSEL_MSG, WPARAM(0), LPARAM(0));

                rt.slider_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("msctls_trackbar32"),
                    "WorkerBudgetSlider",
                    WS_TABSTOP.0 | TBS_AUTOTICKS_STYLE,
                    14,
                    116,
                    330,
                    38,
                    4103,
                );
                let _ = SendMessageW(HWND(rt.slider_hwnd as *mut c_void), TBM_SETRANGE_MSG, WPARAM(1), LPARAM(((100usize) << 16) as isize));
                let _ = SendMessageW(HWND(rt.slider_hwnd as *mut c_void), TBM_SETPOS_MSG, WPARAM(1), LPARAM(init.current_threads as isize));

                rt.btn1_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Apply Shared Preferences", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 365, 116, 235, 36, 4104);
            }
            "mys_renderer" => {
                rt.banner_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "WebView2 / Monaco Surface & GDI Diagnostics", 0, 14, 10, 430, 22, 6001);
                rt.status_hwnd = create_mc(hwnd, hinst, w!("STATIC"), "Renderer: BLANK_SURFACE | GDI_LEAK=ACTIVE | ORPHAN_OVERLAY=ACTIVE", 0, 14, 34, 435, 22, 6002);
                rt.btn1_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Reload WebView2 Surface", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 14, 62, 205, 32, 6101);
                rt.btn2_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Stop GDI Leak & GC", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 230, 62, 205, 32, 6102);
                rt.btn3_hwnd = create_mc(hwnd, hinst, w!("BUTTON"), "Dismiss Orphan Overlay", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 14, 102, 205, 32, 6103);
                let _ = create_mc(hwnd, hinst, w!("BUTTON"), "Simulate Crash (0xC0000005)", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 230, 102, 205, 32, 6104);
                rt.blank_surface_hwnd = create_mc(
                    hwnd,
                    hinst,
                    w!("CubitBlankSurfaceClass"),
                    "WebView2Viewport",
                    WS_BORDER.0,
                    14,
                    146,
                    420,
                    155,
                    6201,
                );
                if init.renderer_orphan_overlay {
                    let ot = wide("Orphaned Drag Compass");
                    if let Ok(oh) = CreateWindowExW(
                        WS_EX_TOPMOST,
                        w!("CubitMysOrphanOverlayClass"),
                        PCWSTR(ot.as_ptr()),
                        WS_POPUP | WS_BORDER | WS_VISIBLE,
                        1240,
                        635,
                        195,
                        65,
                        hwnd,
                        None,
                        hinst,
                        None,
                    ) {
                        disable_dwm(oh);
                        let _ = ShowWindow(oh, SW_SHOWNOACTIVATE);
                        let _ = UpdateWindow(oh);
                        rt.orphan_overlay_hwnd = oh.0 as usize;
                    }
                }
            }
            "mys_bystander" => {
                let _ = create_mc(hwnd, hinst, w!("BUTTON"), "Approve Wire Transfer", BS_PUSHBUTTON as u32, 24, 52, 230, 42, 9999);
            }
            _ => {}
        }

        *MYS_RT.lock() = Some(rt);
        disable_dwm(hwnd);
        if role == "mys_bystander" {
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = UpdateWindow(hwnd);

        // 300-second safety auto-terminate so live multi-turn agent debugging has plenty of room
        // while guaranteeing zero stranded processes.
        let _ = SetTimer(hwnd, TIMER_MYS_KILL, 300_000, None);
        let _ = SetTimer(hwnd, TIMER_MYS_SYNC, 25, None);
        if role == "mys_vbe" {
            let next_chaos = 1800 + (os_entropy_u64() % 2400) as u32;
            let _ = SetTimer(hwnd, TIMER_MYS_CHAOS, next_chaos, None);
        } else if role == "mys_word_host" {
            let next_clobber = 1200 + (os_entropy_u64() % 1300) as u32;
            let _ = SetTimer(hwnd, TIMER_MYS_CLOBBER, next_clobber, None);
        } else if role == "mys_renderer" {
            let _ = SetTimer(hwnd, TIMER_MYS_GDI_LEAK, 180, None);
        }

        let self_pid = std::process::id();
        shm.mutate(|st| {
            st.peers.insert(role.to_string(), (self_pid, raw as u64));
        });

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let ev = with_mys(|rt| rt.unfreeze_evt).unwrap_or_default();
        if !ev.0.is_null() {
            let _ = CloseHandle(ev);
        }
    }
    Ok(())
}

/// Simulates stochastic 22% COM / IPC busy rejection (`RPC_E_CALL_REJECTED`) under non-deterministic OS entropy!
fn stochastic_rpc_rejected(level: u8) -> bool {
    if level < 2 {
        return false;
    }
    (os_entropy_u64() % 100) < 22
}

fn mys_scroll_by(delta_px: i32) {
    let plan = with_mys(|rt| {
        if rt.scroll_pane_hwnd == 0 {
            return None;
        }
        rt.scroll_y = (rt.scroll_y + delta_px).clamp(0, rt.max_scroll_y);
        let sy = rt.scroll_y;
        let list: Vec<_> = rt
            .scroll_children
            .iter()
            .map(|c| (c.hwnd, c.x, c.base_y - sy, c.w, c.h))
            .collect();
        Some((rt.scroll_pane_hwnd, list))
    })
    .flatten();
    if let Some((pane, list)) = plan {
        unsafe {
            for (ch, x, ny, w, h) in list {
                let _ = MoveWindow(HWND(ch as *mut c_void), x, ny, w, h, false);
            }
            let _ = InvalidateRect(HWND(pane as *mut c_void), None, true);
        }
    }
}

unsafe fn show_diagnostic_tooltip(owner: HWND, badge_rect: Rect, text: &str) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let tw = wide(text);
    let Ok(tt) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitTooltipPopupClass"),
            PCWSTR(tw.as_ptr()),
            WS_POPUP | WS_BORDER | WS_VISIBLE,
            badge_rect.x - 120,
            badge_rect.bottom() + 4,
            460,
            34,
            owner,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    disable_dwm(tt);
    unsafe {
        let _ = ShowWindow(tt, SW_SHOWNOACTIVATE);
        let _ = UpdateWindow(tt);
    }
    tt.0 as usize
}

unsafe fn spawn_mys_compass(owner: HWND, group_rect: Rect) -> (usize, Vec<(usize, String)>) {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return (0, Vec::new());
    };
    let cw = 220;
    let ch = 220;
    let cx = group_rect.center().x - cw / 2;
    let cy = group_rect.center().y - ch / 2;
    let Ok(popup) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitMysCompassClass"),
            w!("DockingCompassOverlay"),
            WS_POPUP | WS_BORDER | WS_VISIBLE,
            cx,
            cy,
            cw,
            ch,
            owner,
            None,
            hinst,
            None,
        )
    }) else {
        return (0, Vec::new());
    };
    let specs = [
        ("Compass-North", 68, 8, 84, 44, 7801),
        ("Compass-West", 8, 86, 60, 46, 7802),
        ("Compass-Center", 76, 86, 68, 46, 7803),
        ("Compass-East", 152, 86, 60, 46, 7804),
        ("Compass-South", 68, 166, 84, 44, 7805),
    ];
    let mut zones = Vec::with_capacity(5);
    for (name, zx, zy, zw, zh, zid) in specs {
        let z = create_mc(popup, hinst, w!("CubitMysZoneClass"), name, WS_BORDER.0, zx, zy, zw, zh, zid);
        zones.push((z, name.to_string()));
    }
    disable_dwm(popup);
    unsafe {
        let _ = ShowWindow(popup, SW_SHOWNOACTIVATE);
        let _ = UpdateWindow(popup);
    }
    (popup.0 as usize, zones)
}

unsafe fn spawn_mys_modal(owner: HWND) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let title = wide("VBE Autosave & Extensibility Prompt");
    let Ok(mh) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitMysModalClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            555,
            175,
            390,
            165,
            owner,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let _ = create_mc(mh, hinst, w!("STATIC"), "Background autosave snapshot conflict detected.", 0, 16, 16, 350, 24, 8600);
    let _ = create_mc(mh, hinst, w!("BUTTON"), "Keep Live Buffer", BS_PUSHBUTTON as u32, 20, 58, 165, 36, 8601);
    let _ = create_mc(mh, hinst, w!("BUTTON"), "Revert Changes", BS_PUSHBUTTON as u32, 205, 58, 150, 36, 8602);
    disable_dwm(mh);
    unsafe {
        let _ = ShowWindow(mh, SW_SHOW);
        let _ = SetForegroundWindow(mh);
        let _ = UpdateWindow(mh);
        let _ = SetTimer(mh, TIMER_MYS_KILL, 60_000, None);
    }
    mh.0 as usize
}

unsafe extern "system" fn mys_overlay_pane_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x002B241E));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_blank_surface_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let is_blank = with_mys(|rt| rt.shm.read().renderer_blank_surface).unwrap_or(true);
                if is_blank {
                    // Solid uniform white surface simulating a dead/blank WebView2 compositor!
                    let br = CreateSolidBrush(COLORREF(0x00FFFFFF));
                    FillRect(hdc, &rc, br);
                    let _ = DeleteObject(br);
                } else {
                    // Healthy multi-band Monaco editor surface!
                    let bg = CreateSolidBrush(COLORREF(0x001E1E1E));
                    FillRect(hdc, &rc, bg);
                    let _ = DeleteObject(bg);
                    let accent1 = CreateSolidBrush(COLORREF(0x00D4883C));
                    let accent2 = CreateSolidBrush(COLORREF(0x006A9955));
                    for row in 0..8 {
                        let band = RECT {
                            left: rc.left + 12 + (row % 3) * 18,
                            top: rc.top + 12 + row * 16,
                            right: (rc.right - 24 - (row % 4) * 35).max(rc.left + 40),
                            bottom: rc.top + 22 + row * 16,
                        };
                        FillRect(hdc, &band, if row % 2 == 0 { accent1 } else { accent2 });
                    }
                    let _ = DeleteObject(accent1);
                    let _ = DeleteObject(accent2);
                }
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_orphan_overlay_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x001C52B8));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_tooltip_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x00C8F7FF));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_hover_badge_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_MOUSEMOVE => {
                let info = with_mys(|rt| {
                    (
                        rt.main_hwnd,
                        rt.tooltip_popup_hwnd,
                        rt.shm.read(),
                    )
                });
                if let Some((main_h, existing_tt, st)) = info {
                    let fault_mod = MODULE_NAMES[st.faulty_module_idx];
                    let tip = format!(
                        "Diagnostic Tooltip: Fault in {fault_mod} (needs `{}`). DockRequirement={}",
                        st.required_fix_snippet.replace('\n', " / "),
                        if st.need_docking {
                            st.required_dock_zone.as_str()
                        } else {
                            "None"
                        }
                    );
                    if existing_tt == 0 {
                        let br = hwnd_rect(hwnd.0 as usize);
                        let tt = show_diagnostic_tooltip(HWND(main_h as *mut c_void), br, &tip);
                        with_mys(|rt| rt.tooltip_popup_hwnd = tt);
                    } else {
                        set_text_if_changed(existing_tt, &tip);
                    }
                    let _ = SetTimer(HWND(main_h as *mut c_void), TIMER_MYS_TOOLTIP_HIDE, 4000, None);
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x0024A0E0));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_scroll_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_MOUSEWHEEL => {
                let wheel = ((wparam.0 >> 16) as i16) as i32;
                mys_scroll_by((-wheel * 34) / 120);
                LRESULT(0)
            }
            WM_COMMAND => {
                if let Ok(parent) = GetParent(hwnd) {
                    if !parent.0.is_null() {
                        return SendMessageW(parent, WM_COMMAND, wparam, lparam);
                    }
                }
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_compass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x00252525));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_zone_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x006A4C2A));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_dock_hdr_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_LBUTTONDOWN => {
                let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                with_mys(|rt| {
                    rt.dragging = true;
                    rt.drag_dx = lx;
                    rt.drag_dy = ly;
                });
                let _ = SetCapture(hwnd);
                LRESULT(0)
            }
            WM_MOUSEMOVE => {
                let ctx = with_mys(|rt| {
                    if rt.dragging {
                        Some((rt.main_hwnd, rt.editor_group_hwnd, rt.compass_hwnd, rt.drag_dx, rt.drag_dy))
                    } else {
                        None
                    }
                })
                .flatten();
                if let Some((main_h, group_h, comp_h, dx, dy)) = ctx {
                    let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                    let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                    let mut pt_s = POINT { x: lx, y: ly };
                    let _ = ClientToScreen(hwnd, &mut pt_s);
                    let cur_pt = Point::new(pt_s.x, pt_s.y);
                    if let Ok(parent) = GetParent(hwnd) {
                        let mut tl = POINT { x: pt_s.x - dx, y: pt_s.y - dy };
                        let _ = ScreenToClient(parent, &mut tl);
                        let r = hwnd_rect(raw);
                        let _ = MoveWindow(hwnd, tl.x, tl.y, r.width, r.height, true);
                    }
                    let gr = hwnd_rect(group_h);
                    if comp_h == 0 && !gr.is_empty() && gr.contains_point(cur_pt) {
                        let (cp, zones) = spawn_mys_compass(HWND(main_h as *mut c_void), gr);
                        with_mys(|rt| {
                            rt.compass_hwnd = cp;
                            rt.compass_zones = zones;
                        });
                    }
                }
                LRESULT(0)
            }
            WM_LBUTTONUP => {
                let drop = with_mys(|rt| {
                    if !rt.dragging {
                        return None;
                    }
                    rt.dragging = false;
                    let cp = rt.compass_hwnd;
                    rt.compass_hwnd = 0;
                    let zones = std::mem::take(&mut rt.compass_zones);
                    Some((cp, zones, Arc::clone(&rt.shm)))
                })
                .flatten();
                if let Some((cp, zones, shm)) = drop {
                    let _ = ReleaseCapture();
                    let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                    let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                    let mut pt_s = POINT { x: lx, y: ly };
                    let _ = ClientToScreen(hwnd, &mut pt_s);
                    let drop_pt = Point::new(pt_s.x, pt_s.y);
                    let hit = zones
                        .iter()
                        .find(|(zh, _)| hwnd_rect(*zh).contains_point(drop_pt))
                        .map(|(_, zn)| zn.clone());
                    if cp != 0 {
                        let _ = DestroyWindow(HWND(cp as *mut c_void));
                    }
                    let r = hwnd_rect(raw);
                    let _ = MoveWindow(hwnd, 18, 178, r.width, r.height, true);
                    if let Some(zname) = hit {
                        shm.mutate(|st| {
                            if zname == st.required_dock_zone {
                                st.tests_pane_docked = true;
                                st.last_test_summary = format!("Tests Pane docked at {zname}");
                            } else {
                                st.tests_pane_docked = false;
                                st.last_test_summary = format!(
                                    "Tests Pane docked at {zname}, expected {}",
                                    st.required_dock_zone
                                );
                            }
                        });
                    }
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x00CC7A22));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_context_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_CONTEXTMENU => {
                let Some(shm) = with_mys(|rt| Arc::clone(&rt.shm)) else {
                    return LRESULT(0);
                };
                let Ok(owner) = GetParent(hwnd) else {
                    return LRESULT(0);
                };
                let Ok(hmenu) = CreatePopupMenu() else {
                    return LRESULT(0);
                };
                let i1 = wide("Write Hidden Attributes & Seal");
                let i2 = wide("Export Portable CodeStyle");
                let i3 = wide("Legacy VB5 Export (Disabled)");
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(MF_STRING_FLAG),
                    9501,
                    PCWSTR(i1.as_ptr()),
                );
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(MF_SEPARATOR_FLAG),
                    0,
                    PCWSTR::null(),
                );
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(MF_STRING_FLAG),
                    9502,
                    PCWSTR(i2.as_ptr()),
                );
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(
                        MF_STRING_FLAG | MF_GRAYED_FLAG,
                    ),
                    9503,
                    PCWSTR(i3.as_ptr()),
                );

                let mut pt = POINT::default();
                let _ = GetCursorPos(&mut pt);
                let _ = SetForegroundWindow(owner);
                let cmd = TrackPopupMenu(
                    hmenu,
                    TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_RIGHTBUTTON,
                    pt.x,
                    pt.y,
                    0,
                    owner,
                    None,
                );
                let _ = DestroyMenu(hmenu);

                if cmd.0 as usize == 9501 {
                    shm.mutate(|st| {
                        if st.host_formula_editing {
                            st.last_test_summary = "Seal blocked: OfficeHost has uncommitted formula edit".into();
                        } else {
                            st.attributes_sealed = true;
                            st.last_test_summary = "Hidden module attributes written & sealed".into();
                        }
                    });
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x00553D4E));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_modal_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_TIMER => {
                if wparam.0 == TIMER_MYS_KILL {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let notify = (wparam.0 >> 16) & 0xFFFF;
                if notify == 0 && (id == 8601 || id == 8602) {
                    let main_h = with_mys(|rt| {
                        rt.modal_hwnd = 0;
                        rt.shm.mutate(|st| {
                            st.popups_dismissed += 1;
                            if id == 8602 {
                                // Revert Changes resets module_fixed!
                                st.module_fixed = false;
                            }
                        });
                        rt.main_hwnd
                    })
                    .unwrap_or(0);
                    let _ = DestroyWindow(hwnd);
                    if main_h != 0 {
                        let _ = SetForegroundWindow(HWND(main_h as *mut c_void));
                    }
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x002D2D88));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mys_main_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_TIMER => {
                let tid = wparam.0;
                if tid == TIMER_MYS_KILL {
                    let _ = DestroyWindow(hwnd);
                } else if tid == TIMER_MYS_TOOLTIP_HIDE {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_MYS_TOOLTIP_HIDE);
                    let tt = with_mys(|rt| {
                        let t = rt.tooltip_popup_hwnd;
                        rt.tooltip_popup_hwnd = 0;
                        t
                    })
                    .unwrap_or(0);
                    if tt != 0 {
                        let _ = DestroyWindow(HWND(tt as *mut c_void));
                    }
                } else if tid == TIMER_MYS_CHAOS {
                    // Non-deterministic runtime chaos: slight window drift or sporadic modal prompt!
                    let e = os_entropy_u64();
                    let next_ms = 2200 + (e % 3000) as u32;
                    let _ = SetTimer(hwnd, TIMER_MYS_CHAOS, next_ms, None);
                    let can_chaos = with_mys(|rt| {
                        let st = rt.shm.read();
                        !st.solved && rt.modal_hwnd == 0 && rt.compass_hwnd == 0
                    })
                    .unwrap_or(false);
                    if can_chaos {
                        if (e % 5) == 0 {
                            let _ = PostMessageW(hwnd, WM_MYS_SPAWN_MODAL, WPARAM(0), LPARAM(0));
                        } else {
                            let r = hwnd_rect(hwnd.0 as usize);
                            if !r.is_empty() {
                                let dx = ((e >> 8) % 13) as i32 - 6;
                                let dy = ((e >> 16) % 11) as i32 - 5;
                                let nx = (r.x + dx).clamp(450, 560);
                                let ny = (r.y + dy).clamp(25, 90);
                                let _ = SetWindowPos(
                                    hwnd,
                                    HWND::default(),
                                    nx,
                                    ny,
                                    0,
                                    0,
                                    SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                                );
                            }
                        }
                    }
                } else if tid == TIMER_MYS_GDI_LEAK {
                    // Safely leak up to 85 GDI brushes so Cubit's ProcessForensicsTracker catches [GDI_HANDLE_LEAK] live!
                    with_mys(|rt| {
                        let st = rt.shm.read();
                        if st.renderer_gdi_leaking && !st.shutdown && rt.leaked_brushes.len() < 85 {
                            for k in 0..10 {
                                let br = CreateSolidBrush(COLORREF(0x00102030 + (k as u32) * 7));
                                if !br.0.is_null() {
                                    rt.leaked_brushes.push(br.0 as isize);
                                }
                            }
                        }
                    });
                } else if tid == TIMER_MYS_CLOBBER {
                    let next_ms = 1200 + (os_entropy_u64() % 1400) as u32;
                    let _ = SetTimer(hwnd, TIMER_MYS_CLOBBER, next_ms, None);
                    with_mys(|rt| {
                        rt.shm.mutate(|st| {
                            if st.word_auto_clobber_prefs && !st.shutdown && !st.solved {
                                if !st.vim_normal_lock || st.current_dialect != "VB6-Legacy" {
                                    st.vim_normal_lock = true;
                                    st.current_dialect = "VB6-Legacy".into();
                                    st.word_clobber_count += 1;
                                    st.last_test_summary =
                                        "Shared preferences overwritten by Spec.docm - WordHost background sync".into();
                                }
                            }
                        });
                    });
                } else if tid == TIMER_MYS_ANALYZE {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_MYS_ANALYZE);
                    with_mys(|rt| {
                        let rev = rt.pending_analyze_rev;
                        rt.shm.mutate(|st| {
                            if !st.host_bridge_detached && !st.analyzer_stale_cache {
                                st.analyzer_synced_rev = rev;
                            }
                        });
                    });
                } else if tid == TIMER_MYS_SYNC {
                    let snap = with_mys(|rt| {
                        (
                            rt.role.clone(),
                            rt.banner_hwnd,
                            rt.status_hwnd,
                            rt.detail_hwnd,
                            rt.btn1_hwnd,
                            rt.btn2_hwnd,
                            rt.btn3_hwnd,
                            rt.pending_analyze_rev,
                            rt.shm.read(),
                        )
                    });
                    if let Some((role, banner_h, status_h, detail_h, b1, b2, b3, pend_rev, st)) = snap {
                        if st.shutdown {
                            let _ = DestroyWindow(hwnd);
                            return LRESULT(0);
                        }
                        match role.as_str() {
                            "mys_host" => {
                                let mut parts = Vec::new();
                                if st.host_formula_editing {
                                    parts.push("FormulaEdit=ACTIVE(Blocks VBE)");
                                } else {
                                    parts.push("FormulaEdit=Committed");
                                }
                                if st.host_macros_blocked {
                                    parts.push("Trust=MACROS_BLOCKED");
                                } else {
                                    parts.push("Trust=MacrosEnabled");
                                }
                                if st.host_bridge_detached {
                                    parts.push("Bridge=DETACHED");
                                } else {
                                    parts.push("Bridge=Connected");
                                }
                                set_text_if_changed(status_h, &parts.join(" | "));
                                set_enabled_if_changed(b1, st.host_formula_editing);
                                set_enabled_if_changed(b2, st.host_macros_blocked);
                                set_enabled_if_changed(b3, st.host_bridge_detached);
                            }
                            "mys_vbe" => {
                                let cur_mod = MODULE_NAMES[st.selected_module_idx];
                                set_text_if_changed(banner_h, &format!("Active Module: {cur_mod}"));
                                let mut flags = Vec::new();
                                if st.vbe_in_break_mode {
                                    flags.push("[BREAK MODE PAUSED]");
                                } else {
                                    flags.push("[Design Mode]");
                                }
                                if st.vim_normal_lock {
                                    flags.push("Vim=NORMAL_INTERCEPT(Blocks Typing)");
                                }
                                if !st.attributes_sealed {
                                    flags.push("Attrs=UNSEALED");
                                } else {
                                    flags.push("Attrs=Sealed");
                                }
                                if !st.tests_pane_docked {
                                    flags.push("TestsPane=UNDOCKED");
                                } else {
                                    flags.push("TestsPane=Docked");
                                }
                                set_text_if_changed(status_h, &flags.join(" | "));
                                set_text_if_changed(detail_h, &format!("Outcome: {}", st.last_test_summary));
                                set_enabled_if_changed(b1, st.vbe_in_break_mode);
                            }
                            "mys_analyzer" => {
                                if st.word_symbol_lock_held && !st.shutdown {
                                    set_text_if_changed(
                                        status_h,
                                        "Pipe: DEADLOCKED (Waiting on Shared Symbol Lock in WordHost)",
                                    );
                                    set_text_if_changed(
                                        detail_h,
                                        "Diagnostics: UI thread blocked on cross-process Symbol DB mutex",
                                    );
                                    let _ = UpdateWindow(hwnd);
                                    let ev = with_mys(|rt| rt.unfreeze_evt).unwrap_or_default();
                                    if !ev.0.is_null() {
                                        // Genuine OS kernel UI-thread wait: blocks message pumping until WordHost signals SetEvent!
                                        let _ = WaitForSingleObject(ev, 180_000);
                                    }
                                    return LRESULT(0);
                                }
                                if st.host_bridge_detached {
                                    set_text_if_changed(status_h, "Pipe: DISCONNECTED (Re-attach VBE Bridge in OfficeHost)");
                                } else if st.analyzer_stale_cache {
                                    set_text_if_changed(status_h, "Pipe: Connected | Cache: STALE_AST_LOCK (Flush Required)");
                                } else {
                                    if st.editor_rev > st.analyzer_synced_rev && st.editor_rev != pend_rev {
                                        with_mys(|rt| rt.pending_analyze_rev = st.editor_rev);
                                        let jitter_ms = 35 + (os_entropy_u64() % 95) as u32;
                                        let _ = SetTimer(hwnd, TIMER_MYS_ANALYZE, jitter_ms, None);
                                    }
                                    set_text_if_changed(
                                        status_h,
                                        &format!("Pipe: Connected | SyncedRev={}/{}", st.analyzer_synced_rev, st.editor_rev),
                                    );
                                }
                                let err_mod = MODULE_NAMES[st.faulty_module_idx];
                                let diag_msg = if st.module_fixed && st.analyzer_synced_rev == st.editor_rev && !st.analyzer_stale_cache {
                                    "Diagnostics: 0 errors (Clean AST)".to_string()
                                } else {
                                    format!("Diagnostics: 1 error in {err_mod} (hover VBE [!] badge for required header)")
                                };
                                set_text_if_changed(detail_h, &diag_msg);
                                set_enabled_if_changed(b1, st.analyzer_stale_cache);
                            }
                            "mys_word_host" => {
                                let lock_str = if st.word_symbol_lock_held {
                                    "SymbolLock=HELD(Freezes Analyzer)"
                                } else {
                                    "SymbolLock=Released"
                                };
                                let sync_str = if st.word_auto_clobber_prefs {
                                    "PrefSync=AUTO_CLOBBERING(VB6-Legacy+Vim)"
                                } else {
                                    "PrefSync=Isolated"
                                };
                                set_text_if_changed(status_h, &format!("{lock_str} | {sync_str}"));
                                set_text_if_changed(
                                    detail_h,
                                    &format!("SharedStore Clobbers: {}", st.word_clobber_count),
                                );
                                set_enabled_if_changed(b1, st.word_symbol_lock_held);
                            }
                            "mys_renderer" => {
                                let leaked_cnt = with_mys(|rt| rt.leaked_brushes.len()).unwrap_or(0);
                                set_text_if_changed(
                                    status_h,
                                    &format!(
                                        "Surface={} | GdiLeak={}({}) | OrphanOverlay={}",
                                        if st.renderer_blank_surface { "BLANK_WHITE" } else { "Healthy" },
                                        if st.renderer_gdi_leaking { "LEAKING" } else { "Clean" },
                                        leaked_cnt,
                                        if st.renderer_orphan_overlay { "STUCK_VISIBLE" } else { "Dismissed" }
                                    ),
                                );
                                set_enabled_if_changed(b1, st.renderer_blank_surface);
                                set_enabled_if_changed(b2, st.renderer_gdi_leaking || leaked_cnt > 0);
                                set_enabled_if_changed(b3, st.renderer_orphan_overlay);
                            }
                            "mys_prefs" => {
                                let info = format!(
                                    "TargetConfig: Dialect={} (cur={}) | WorkerBudget={} (cur={}) | DockZone={}",
                                    st.required_dialect,
                                    st.current_dialect,
                                    st.required_threads,
                                    st.current_threads,
                                    if st.need_docking { st.required_dock_zone.as_str() } else { "Any" }
                                );
                                set_text_if_changed(status_h, &info);
                                // Reflect external split-brain clobbers from WordHost onto live controls!
                                if let Some((chk_h, combo_h, dialects)) =
                                    with_mys(|rt| (rt.chk1_hwnd, rt.combo_hwnd, rt.dialects.clone()))
                                {
                                    if chk_h != 0 && is_checked(chk_h) != st.vim_normal_lock && st.word_auto_clobber_prefs {
                                        let _ = SendMessageW(
                                            HWND(chk_h as *mut c_void),
                                            BM_SETCHECK,
                                            WPARAM(usize::from(st.vim_normal_lock)),
                                            LPARAM(0),
                                        );
                                    }
                                    if combo_h != 0 && st.word_auto_clobber_prefs && st.current_dialect == "VB6-Legacy" {
                                        if let Some(pos) = dialects.iter().position(|d| d == "VB6-Legacy") {
                                            let cur = SendMessageW(
                                                HWND(combo_h as *mut c_void),
                                                CB_GETCURSEL_MSG,
                                                WPARAM(0),
                                                LPARAM(0),
                                            )
                                            .0 as usize;
                                            if cur != pos {
                                                let _ = SendMessageW(
                                                    HWND(combo_h as *mut c_void),
                                                    CB_SETCURSEL_MSG,
                                                    WPARAM(pos),
                                                    LPARAM(0),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                LRESULT(0)
            }
            WM_ACTIVATE => {
                // Split-brain focus transition clobber: when WordHost loses or gains activation while
                // Auto-Clobber is checked, it flushes its legacy VB6 preferences into the shared store!
                with_mys(|rt| {
                    if rt.role == "mys_word_host" {
                        rt.shm.mutate(|st| {
                            if st.word_auto_clobber_prefs && !st.shutdown && !st.solved {
                                if !st.vim_normal_lock || st.current_dialect != "VB6-Legacy" {
                                    st.vim_normal_lock = true;
                                    st.current_dialect = "VB6-Legacy".into();
                                    st.word_clobber_count += 1;
                                    st.last_test_summary =
                                        "Shared preferences clobbered on WordHost focus transition".into();
                                }
                            }
                        });
                    }
                });
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_MYS_SPAWN_MODAL => {
                let mh = spawn_mys_modal(hwnd);
                with_mys(|rt| rt.modal_hwnd = mh);
                LRESULT(0)
            }
            WM_MOUSEWHEEL => {
                let wheel = ((wparam.0 >> 16) as i16) as i32;
                mys_scroll_by((-wheel * 34) / 120);
                LRESULT(0)
            }
            WM_NOTIFY => {
                if lparam.0 != 0 {
                    let hdr = &*(lparam.0 as *const NmHdr);
                    if hdr.code == TCN_SELCHANGE_CODE {
                        let sel = SendMessageW(hdr.hwnd_from, TCM_GETCURSEL_MSG, WPARAM(0), LPARAM(0)).0;
                        if (0..3).contains(&(sel as usize)) {
                            let pages = with_mys(|rt| rt.tab_pages.clone());
                            if let Some(pages) = pages {
                                for (pidx, children) in pages.iter().enumerate() {
                                    let cmd = if pidx == sel as usize { SW_SHOW } else { SW_HIDE };
                                    for &ch in children {
                                        if ch != 0 {
                                            let _ = ShowWindow(HWND(ch as *mut c_void), cmd);
                                        }
                                    }
                                }
                                let _ = UpdateWindow(hwnd);
                            }
                        }
                    }
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let notify = (wparam.0 >> 16) & 0xFFFF;

                // Code editor buffer edits in XlideVbe
                if notify == EN_CHANGE_NOTIFY && id == 2501 {
                    let suppressed = with_mys(|rt| rt.suppress_edit_event).unwrap_or(false);
                    if suppressed {
                        return LRESULT(0);
                    }
                    let edit_h = lparam.0 as usize;
                    let new_txt = read_text(edit_h);
                    let revert_to = with_mys(|rt| {
                        rt.shm.mutate(|st| {
                            if st.vim_normal_lock {
                                st.last_test_summary =
                                    "Edit swallowed by Vim Normal Key Intercept (check Preferences process)".into();
                                Some(st.module_sources[st.selected_module_idx].clone())
                            } else {
                                let idx = st.selected_module_idx;
                                st.module_sources[idx] = new_txt.clone();
                                st.editor_rev += 1;
                                // Check whether faulty module now contains required fix snippet (matching single-line or multi-line tokens)
                                let req_tokens: Vec<&str> = st.required_fix_snippet.lines().collect();
                                let fixed = st
                                    .module_sources
                                    .get(st.faulty_module_idx)
                                    .map(|src| req_tokens.iter().all(|tok| src.contains(tok.trim())))
                                    .unwrap_or(false);
                                st.module_fixed = fixed;
                                None
                            }
                        })
                    })
                    .flatten();
                    if let Some(old_txt) = revert_to {
                        with_mys(|rt| rt.suppress_edit_event = true);
                        set_text_if_changed(edit_h, &old_txt);
                        with_mys(|rt| rt.suppress_edit_event = false);
                    }
                    return LRESULT(0);
                }

                if notify == CBN_SELCHANGE_NOTIFY {
                    return LRESULT(0);
                }

                if notify == 0 {
                    match id {
                        9999 => {
                            with_mys(|rt| rt.shm.mutate(|st| st.bystander_touches += 1));
                        }
                        // OfficeHost actions (subject to stochastic COM busy jitter on Level >= 2!)
                        1101 => {
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    if stochastic_rpc_rejected(st.level) {
                                        st.rpc_busy_rejections += 1;
                                        st.last_test_summary = "RPC_E_CALL_REJECTED (Host busy, retry Commit Formula)".into();
                                    } else {
                                        st.host_formula_editing = false;
                                        st.last_test_summary = "Host formula committed".into();
                                    }
                                });
                            });
                        }
                        1102 => {
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.host_macros_blocked = false;
                                    st.last_test_summary = "Host macros enabled".into();
                                });
                            });
                        }
                        1103 => {
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.host_bridge_detached = false;
                                    st.editor_rev += 1;
                                    st.last_test_summary = "Host VBE Extensibility Bridge re-attached".into();
                                });
                            });
                        }
                        // VBE: Reset Debugger
                        2101 => {
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    if st.word_symbol_lock_held {
                                        st.last_test_summary = "Blocked: Analyzer Service UI thread is DEADLOCKED by WordHost Shared Symbol Lock".into();
                                    } else if st.word_auto_clobber_prefs {
                                        st.last_test_summary = "Unstable Shared Store: Spec.docm - WordHost has Auto-Clobber active".into();
                                    } else if st.renderer_blank_surface {
                                        st.last_test_summary = "Blocked: WebView2 Renderer surface is blank/unpainted (reload in Renderer Host)".into();
                                    } else if st.renderer_gdi_leaking {
                                        st.last_test_summary = "Blocked: WebView2 Renderer is leaking GDI handles (Stop GDI Leak & GC)".into();
                                    } else if st.renderer_orphan_overlay {
                                        st.last_test_summary = "Blocked: Orphaned topmost Drag Compass overlay is stuck visible".into();
                                    } else if st.host_formula_editing {
                                        st.last_test_summary = "Cannot Reset Debugger while OfficeHost is in Formula Edit mode".into();
                                    } else {
                                        st.vbe_in_break_mode = false;
                                        st.last_test_summary = "Debugger reset to Design Mode".into();
                                    }
                                });
                            });
                        }
                        // VBE: Compile Project
                        2102 => {
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    if st.word_symbol_lock_held {
                                        st.last_test_summary = "Blocked: Analyzer Service UI thread is DEADLOCKED by WordHost Shared Symbol Lock".into();
                                    } else if st.word_auto_clobber_prefs {
                                        st.last_test_summary = "Unstable Shared Store: Spec.docm - WordHost has Auto-Clobber active".into();
                                    } else if st.renderer_blank_surface {
                                        st.last_test_summary = "Blocked: WebView2 Renderer surface is blank/unpainted (reload in Renderer Host)".into();
                                    } else if st.renderer_gdi_leaking {
                                        st.last_test_summary = "Blocked: WebView2 Renderer is leaking GDI handles (Stop GDI Leak & GC)".into();
                                    } else if st.renderer_orphan_overlay {
                                        st.last_test_summary = "Blocked: Orphaned topmost Drag Compass overlay is stuck visible".into();
                                    } else if st.host_formula_editing {
                                        st.last_test_summary = "Compile rejected: OfficeHost in Formula Edit mode".into();
                                    } else if st.vbe_in_break_mode {
                                        st.last_test_summary = "Compile rejected: VBE paused in [BREAK MODE] (click Reset Debugger)".into();
                                    } else if st.current_dialect != st.required_dialect {
                                        st.last_test_summary = format!(
                                            "Compile failed: dialect mismatch ({}, need {} in Preferences)",
                                            st.current_dialect, st.required_dialect
                                        );
                                    } else if !st.module_fixed {
                                        st.last_test_summary = format!(
                                            "Compile failed: syntax/header error in {}",
                                            MODULE_NAMES[st.faulty_module_idx]
                                        );
                                    } else {
                                        st.last_test_summary = "Compile succeeded (ready to Run @xlide-test)".into();
                                    }
                                });
                            });
                        }
                        // VBE: Run @xlide-test (verifies ALL cross-process conditions!)
                        2103 => {
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    if stochastic_rpc_rejected(st.level) {
                                        st.rpc_busy_rejections += 1;
                                        st.last_test_summary = "RPC_E_CALL_REJECTED (COM channel busy, retry Run @xlide-test)".into();
                                        return;
                                    }
                                    if st.word_symbol_lock_held {
                                        st.last_test_summary = "Blocked: Analyzer Service UI thread is DEADLOCKED by WordHost Shared Symbol Lock".into();
                                    } else if st.word_auto_clobber_prefs {
                                        st.last_test_summary = "Unstable Shared Store: Spec.docm - WordHost has Auto-Clobber active".into();
                                    } else if st.renderer_blank_surface {
                                        st.last_test_summary = "Blocked: WebView2 Renderer surface is blank/unpainted (reload in Renderer Host)".into();
                                    } else if st.renderer_gdi_leaking {
                                        st.last_test_summary = "Blocked: WebView2 Renderer is leaking GDI handles (Stop GDI Leak & GC)".into();
                                    } else if st.renderer_orphan_overlay {
                                        st.last_test_summary = "Blocked: Orphaned topmost Drag Compass overlay is stuck visible".into();
                                    } else if st.host_formula_editing {
                                        st.last_test_summary = "Blocked: OfficeHost has uncommitted formula edit".into();
                                    } else if st.host_macros_blocked {
                                        st.last_test_summary = "0 tests ran: OfficeHost Trust has Macros Blocked".into();
                                    } else if st.host_bridge_detached {
                                        st.last_test_summary = "Blocked: OfficeHost VBE Bridge is detached".into();
                                    } else if st.vbe_in_break_mode {
                                        st.last_test_summary = "Blocked: VBE is paused in [BREAK MODE]".into();
                                    } else if st.analyzer_stale_cache {
                                        st.last_test_summary = "Aborted: Analyzer Service holds STALE_AST_LOCK (flush in Analyzer)".into();
                                    } else if !st.module_fixed {
                                        st.last_test_summary = format!(
                                            "Test build failed in {}",
                                            MODULE_NAMES[st.faulty_module_idx]
                                        );
                                    } else if st.analyzer_synced_rev < st.editor_rev {
                                        st.last_test_summary = format!(
                                            "Analyzer still syncing rev {}/{} (wait briefly and retry)",
                                            st.analyzer_synced_rev, st.editor_rev
                                        );
                                    } else if st.current_dialect != st.required_dialect {
                                        st.last_test_summary = format!(
                                            "Dialect mismatch: cur={}, required={} (Preferences)",
                                            st.current_dialect, st.required_dialect
                                        );
                                    } else if (st.current_threads - st.required_threads).abs() > 1 {
                                        st.last_test_summary = format!(
                                            "WorkerBudget mismatch: cur={}, required={} (Preferences)",
                                            st.current_threads, st.required_threads
                                        );
                                    } else if !st.tests_pane_docked {
                                        st.last_test_summary = format!(
                                            "Tests Pane undocked (dock Tests Tool Pane to {} on Docking & Save tab)",
                                            st.required_dock_zone
                                        );
                                    } else if !st.attributes_sealed {
                                        st.last_test_summary = "Hidden module attributes unsealed (right-click Project Seal Pad on Docking & Save tab)".into();
                                    } else {
                                        st.solved = true;
                                        st.last_test_summary = "ALL @xlide-test SUITES PASSED (GREEN)".into();
                                    }
                                });
                            });
                        }
                        // Project Explorer module open buttons
                        2400..=2430 => {
                            let mod_idx = id - 2400;
                            if mod_idx < MODULE_NAMES.len() {
                                let (edit_h, src) = with_mys(|rt| {
                                    let s = rt.shm.mutate(|st| {
                                        st.selected_module_idx = mod_idx;
                                        st.last_test_summary = format!("Loaded {} into Code tab", MODULE_NAMES[mod_idx]);
                                        st.module_sources[mod_idx].clone()
                                    });
                                    (rt.edit_hwnd, s)
                                })
                                .unwrap_or((0, String::new()));
                                if edit_h != 0 {
                                    with_mys(|rt| rt.suppress_edit_event = true);
                                    set_text_if_changed(edit_h, &src);
                                    with_mys(|rt| rt.suppress_edit_event = false);
                                }
                            }
                        }
                        // Analyzer: Flush Stale AST Cache
                        3101 => {
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    if st.host_bridge_detached {
                                        st.last_test_summary = "Flush failed: Re-attach VBE Bridge in OfficeHost first".into();
                                    } else {
                                        st.analyzer_stale_cache = false;
                                        st.analyzer_synced_rev = st.editor_rev;
                                        st.last_test_summary = "Analyzer AST cache flushed & synced".into();
                                    }
                                });
                            });
                        }
                        // Preferences: Vim Mode checkbox
                        4101 => {
                            let chk = with_mys(|rt| is_checked(rt.chk1_hwnd)).unwrap_or(false);
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.vim_normal_lock = chk;
                                    st.last_test_summary = format!("Vim Normal Intercept = {chk}");
                                });
                            });
                        }
                        // Preferences: Apply Shared Preferences
                        4104 => {
                            let vals = with_mys(|rt| {
                                let chk = is_checked(rt.chk1_hwnd);
                                let cidx = SendMessageW(
                                    HWND(rt.combo_hwnd as *mut c_void),
                                    CB_GETCURSEL_MSG,
                                    WPARAM(0),
                                    LPARAM(0),
                                )
                                .0 as usize;
                                let dialect = rt
                                    .dialects
                                    .get(cidx)
                                    .cloned()
                                    .unwrap_or_else(|| "VB6-Legacy".into());
                                let budget = SendMessageW(
                                    HWND(rt.slider_hwnd as *mut c_void),
                                    TBM_GETPOS_MSG,
                                    WPARAM(0),
                                    LPARAM(0),
                                )
                                .0 as i32;
                                (chk, dialect, budget, Arc::clone(&rt.shm))
                            });
                            if let Some((chk, dialect, budget, shm)) = vals {
                                shm.mutate(|st| {
                                    st.vim_normal_lock = chk;
                                    st.current_dialect = dialect.clone();
                                    st.current_threads = budget;
                                    st.last_test_summary = format!(
                                        "Applied Preferences: Vim={chk}, Dialect={dialect}, WorkerBudget={budget}"
                                    );
                                });
                            }
                        }
                        // WordHost: Release Shared Symbol Lock (wakes deadlocked Analyzer UI thread!)
                        5101 => {
                            let ev = with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.word_symbol_lock_held = false;
                                    st.last_test_summary =
                                        "WordHost released Shared Symbol Lock (Analyzer UI thread unblocked)".into();
                                });
                                rt.unfreeze_evt
                            })
                            .unwrap_or_default();
                            if !ev.0.is_null() {
                                let _ = SetEvent(ev);
                            }
                        }
                        // WordHost: Toggle Sync Legacy Word Prefs (Auto-Clobber)
                        5102 => {
                            let chk = with_mys(|rt| is_checked(rt.chk1_hwnd)).unwrap_or(false);
                            with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.word_auto_clobber_prefs = chk;
                                    st.last_test_summary = format!("WordHost Auto-Clobber Shared Prefs = {chk}");
                                });
                            });
                        }
                        // Renderer: Reload WebView2 Surface (fixes blank white compositor anomaly)
                        6101 => {
                            let surf = with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.renderer_blank_surface = false;
                                    st.last_test_summary = "WebView2 Renderer surface reloaded (healthy)".into();
                                });
                                rt.blank_surface_hwnd
                            })
                            .unwrap_or(0);
                            if surf != 0 {
                                let _ = InvalidateRect(HWND(surf as *mut c_void), None, true);
                                let _ = UpdateWindow(HWND(surf as *mut c_void));
                            }
                        }
                        // Renderer: Stop GDI Leak & GC (frees all leaked HBRUSH handles cleanly)
                        6102 => {
                            let brushes: Vec<isize> = with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.renderer_gdi_leaking = false;
                                    st.last_test_summary = "Renderer GDI handle leak stopped and reclaimed".into();
                                });
                                std::mem::take(&mut rt.leaked_brushes)
                            })
                            .unwrap_or_default();
                            for raw_br in brushes {
                                let _ = DeleteObject(HBRUSH(raw_br as *mut c_void));
                            }
                        }
                        // Renderer: Dismiss Orphan Overlay
                        6103 => {
                            let oh = with_mys(|rt| {
                                rt.shm.mutate(|st| {
                                    st.renderer_orphan_overlay = false;
                                    st.last_test_summary = "Orphaned topmost drag compass dismissed".into();
                                });
                                let h = rt.orphan_overlay_hwnd;
                                rt.orphan_overlay_hwnd = 0;
                                h
                            })
                            .unwrap_or(0);
                            if oh != 0 {
                                let _ = DestroyWindow(HWND(oh as *mut c_void));
                            }
                        }
                        // Renderer: Simulate Crash (0xC0000005 STATUS_ACCESS_VIOLATION exit code for forensics test)
                        6104 => {
                            std::process::exit(0xC000_0005u32 as i32);
                        }
                        _ => {}
                    }
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                let (cp, tt, mo, oh, brushes) = with_mys(|rt| {
                    let c = rt.compass_hwnd;
                    let t = rt.tooltip_popup_hwnd;
                    let m = rt.modal_hwnd;
                    let o = rt.orphan_overlay_hwnd;
                    let brs = std::mem::take(&mut rt.leaked_brushes);
                    rt.compass_hwnd = 0;
                    rt.tooltip_popup_hwnd = 0;
                    rt.modal_hwnd = 0;
                    rt.orphan_overlay_hwnd = 0;
                    (c, t, m, o, brs)
                })
                .unwrap_or((0, 0, 0, 0, Vec::new()));
                for raw_br in brushes {
                    let _ = DeleteObject(HBRUSH(raw_br as *mut c_void));
                }
                if cp != 0 {
                    let _ = DestroyWindow(HWND(cp as *mut c_void));
                }
                if tt != 0 {
                    let _ = DestroyWindow(HWND(tt as *mut c_void));
                }
                if mo != 0 {
                    let _ = DestroyWindow(HWND(mo as *mut c_void));
                }
                if oh != 0 {
                    let _ = DestroyWindow(HWND(oh as *mut c_void));
                }
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}
