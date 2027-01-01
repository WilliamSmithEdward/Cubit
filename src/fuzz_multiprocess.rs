use crate::dpi::{init_dpi_awareness, precise_sleep};
use crate::engine::CubitEngine;
use crate::fuzz_sandbox::{FuzzPhaseTimings, FuzzRunReport};
use crate::introspect::windows::get_cursor_state;
use crate::script::{InterruptRule, ScriptCondition, ScriptRequest, ScriptStep};
use crate::types::{
    Action, ActionTarget, AxFormat, ElementSelector, GuardrailsConfig, IntrospectMode,
    MouseButton, ObserveOptions, ObserveTarget, Point, Rect, elapsed_us,
};
use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    BOOL, COLORREF, CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, POINT, RECT,
    WAIT_ABANDONED, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::Graphics::Dwm::{DWMWA_TRANSITIONS_FORCEDISABLED, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, COLOR_WINDOW, ClientToScreen, CreateSolidBrush, DeleteObject, EndPaint, FillRect,
    GetSysColorBrush, InvalidateRect, PAINTSTRUCT, ScreenToClient, UpdateWindow,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READWRITE, UnmapViewOfFile,
};
use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, IsWindowEnabled, ReleaseCapture, SetCapture,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW,
    CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, ES_AUTOHSCROLL, GetClientRect, GetCursorPos, GetMessageW, GetParent,
    GetWindowRect, GetWindowTextW, HMENU, MSG, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassW, SW_HIDE, SW_SHOW, SW_SHOWNOACTIVATE, SendMessageW,
    SetForegroundWindow, SetTimer, SetWindowTextW, ShowWindow, TPM_LEFTALIGN, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, TPM_TOPALIGN, TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE,
    WM_ACTIVATE, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NOTIFY, WM_PAINT, WM_TIMER, WM_USER, WNDCLASSW,
    WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_DISABLED, WS_EX_TOPMOST,
    WS_OVERLAPPEDWINDOW, WS_POPUP, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::{PCWSTR, s, w};

const SHM_CAPACITY: usize = 16_384;

const TIMER_MP_KILL: usize = 999;
const TIMER_MP_SYNC: usize = 301;
const TIMER_MP_ANALYZE_STEP: usize = 302;
const TIMER_MP_MODAL_FIRE: usize = 303;
const WM_MP_SPAWN_MODAL: u32 = WM_USER + 310;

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
const WA_INACTIVE_VAL: usize = 0;

static INIT_MP_COMCTL: Once = Once::new();

fn ensure_mp_common_controls() {
    INIT_MP_COMCTL.call_once(|| unsafe {
        if let Ok(hmod) = LoadLibraryW(w!("comctl32.dll")) {
            if let Some(proc) = GetProcAddress(hmod, s!("InitCommonControls")) {
                let init_fn: unsafe extern "system" fn() = std::mem::transmute(proc);
                init_fn();
            }
        }
    });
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

struct SplitMix64 {
    s: u64,
}
impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self {
            s: seed.wrapping_add(0x9E37_79B9_7F4A_7C15),
        }
    }
    fn next(&mut self) -> u64 {
        self.s = self.s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn token(&mut self, len: usize) -> String {
        const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        (0..len)
            .map(|_| A[(self.next() as usize) % A.len()] as char)
            .collect()
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_text(h: usize) -> String {
    if h == 0 {
        return String::new();
    }
    let mut b = [0u16; 256];
    let n = unsafe { GetWindowTextW(HWND(h as *mut c_void), &mut b) };
    String::from_utf16_lossy(&b[..n.max(0) as usize])
}

fn set_text_if_changed(h: usize, new_txt: &str) {
    if h == 0 {
        return;
    }
    if read_text(h) != new_txt {
        let wbuf = wide(new_txt);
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
    let cur = unsafe { IsWindowEnabled(hwnd) }.as_bool();
    if cur != en {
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

fn hwnd_screen_rect(h: usize) -> Rect {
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

fn disable_dwm_anim(hwnd: HWND) {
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

/// Cross-process shared memory state bus backed by Win32 `CreateFileMappingW` + `CreateMutexW`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MpBusState {
    pub seed: u64,
    pub tier: u8,
    pub cluster_ready: bool,
    pub shutdown: bool,
    pub solved: bool,
    pub mistakes: u32,
    pub modal_dismissed: bool,
    pub bystander_touches: u32,

    /// Registered `(role -> (pid, hwnd, control_count))` from each spawned OS process.
    pub peers: HashMap<String, (u32, u64, usize)>,

    // Tier 16 & 20: Host Cell-Edit Lock <-> IDE Break-Mode Lockout
    pub host_in_cell_edit: bool,
    pub ide_in_break_mode: bool,
    pub macro_output_ready: bool,
    pub target_patch_code: String,

    // Tier 17 & 20: Out-of-Process Analyzer Revision Convergence
    pub expected_func_token: String,
    pub editor_rev: u32,
    pub editor_text: String,
    pub analyzer_rev: u32,
    pub analyzer_stage: u8,
    pub analyzer_diag_ready: bool,
    pub computed_qf_code: String,
    pub qf_applied: bool,

    // Tier 18 & 20: Cross-Process Docking Lock + 5-Zone Docking Compass
    pub docking_locked: bool,
    pub target_compass_zone: String,
    pub pane_docked_ok: bool,

    // Tier 19: Dual-Host Shared Preference Store + Dirty-on-Blur Clobber
    pub target_preset: String,
    pub target_zoom: i32,
    pub shared_preset: String,
    pub shared_zoom: i32,
    pub shared_rev: u32,
    pub beta_dirty_on_blur: bool,
    pub beta_synced_ack: bool,

    // Tier 20 extras
    pub target_scroll_row: String,
    pub scroll_row_checked: bool,
    pub menu_seal_code: String,
}

struct SharedMemBus {
    map_handle: HANDLE,
    mtx_handle: HANDLE,
    view: MEMORY_MAPPED_VIEW_ADDRESS,
}

unsafe impl Send for SharedMemBus {}
unsafe impl Sync for SharedMemBus {}

impl SharedMemBus {
    fn open_or_create(bus_name: &str) -> Result<Self> {
        let map_w = wide(&format!("Local\\CubitMpMap_{bus_name}"));
        let mtx_w = wide(&format!("Local\\CubitMpMtx_{bus_name}"));
        unsafe {
            let map_handle = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_READWRITE,
                0,
                SHM_CAPACITY as u32,
                PCWSTR(map_w.as_ptr()),
            )
            .map_err(|e| anyhow!("CreateFileMappingW failed: {e}"))?;

            let mtx_handle = CreateMutexW(None, false, PCWSTR(mtx_w.as_ptr()))
                .map_err(|e| {
                    let _ = CloseHandle(map_handle);
                    anyhow!("CreateMutexW failed: {e}")
                })?;

            let view = MapViewOfFile(map_handle, FILE_MAP_ALL_ACCESS, 0, 0, SHM_CAPACITY);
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
            let acquired = w == WAIT_OBJECT_0 || w == WAIT_ABANDONED;
            let slice = std::slice::from_raw_parts_mut(self.view.Value as *mut u8, SHM_CAPACITY);
            let out = f(slice);
            if acquired {
                let _ = ReleaseMutex(self.mtx_handle);
            }
            out
        }
    }

    fn write_state(&self, st: &MpBusState) {
        if let Ok(bytes) = serde_json::to_vec(st) {
            if bytes.len() + 4 <= SHM_CAPACITY {
                self.with_lock(|buf| {
                    let len = bytes.len() as u32;
                    buf[..4].copy_from_slice(&len.to_le_bytes());
                    buf[4..4 + bytes.len()].copy_from_slice(&bytes);
                });
            }
        }
    }

    fn read_state(&self) -> MpBusState {
        self.with_lock(|buf| {
            let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if len == 0 || len + 4 > SHM_CAPACITY {
                return MpBusState::default();
            }
            serde_json::from_slice(&buf[4..4 + len]).unwrap_or_default()
        })
    }

    fn mutate<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut MpBusState) -> R,
    {
        self.with_lock(|buf| {
            let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let mut st: MpBusState = if len > 0 && len + 4 <= SHM_CAPACITY {
                serde_json::from_slice(&buf[4..4 + len]).unwrap_or_default()
            } else {
                MpBusState::default()
            };
            let out = f(&mut st);
            if let Ok(bytes) = serde_json::to_vec(&st) {
                if bytes.len() + 4 <= SHM_CAPACITY {
                    let n = bytes.len() as u32;
                    buf[..4].copy_from_slice(&n.to_le_bytes());
                    buf[4..4 + bytes.len()].copy_from_slice(&bytes);
                }
            }
            out
        })
    }
}

impl Drop for SharedMemBus {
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

// ============================================================================
// Child Worker Process Implementation (`cubit mp-worker --bus <name> --role <role>`)
// ============================================================================

struct ScrollEntry {
    hwnd: usize,
    x: i32,
    base_y: i32,
    w: i32,
    h: i32,
}

struct WorkerRuntime {
    role: String,
    tier: u8,
    bus: Arc<SharedMemBus>,
    main_hwnd: usize,
    status_hwnd: usize,
    clue_hwnd: usize,

    // Role controls
    primary_btn_hwnd: usize,
    secondary_btn_hwnd: usize,
    edit_hwnd: usize,
    lock_chk_hwnd: usize,
    combo_hwnd: usize,
    slider_hwnd: usize,
    presets: Vec<String>,
    had_focus_once: bool,

    // Analyzer worker state
    pending_rev: u32,
    analyze_substep: u8,

    // Docking + Compass overlay state (T18 & T20)
    dock_header_hwnd: usize,
    editor_group_hwnd: usize,
    dragging_pane: bool,
    drag_dx: i32,
    drag_dy: i32,
    compass_popup_hwnd: usize,
    compass_zones: Vec<(usize, String)>,

    // T20 tabs + scroll pane + context pad + modal
    tab_hwnd: usize,
    tab_pages: [Vec<usize>; 3],
    scroll_pane_hwnd: usize,
    scroll_y: i32,
    max_scroll_y: i32,
    scroll_children: Vec<ScrollEntry>,
    scroll_rows: Vec<(usize, String)>,
    context_pad_hwnd: usize,
    modal_hwnd: usize,
}

static WORKER_RT: Mutex<Option<WorkerRuntime>> = Mutex::new(None);

fn with_wrt<F, R>(f: F) -> Option<R>
where
    F: FnOnce(&mut WorkerRuntime) -> R,
{
    let mut g = WORKER_RT.lock();
    g.as_mut().map(f)
}

fn create_c(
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

unsafe fn insert_mp_tab(tab_hwnd: HWND, idx: usize, label: &str) {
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

/// Entrypoint executed inside each spawned child OS process (`cubit mp-worker`).
pub fn run_multiproc_worker(bus_name: &str, role: &str) -> Result<()> {
    init_dpi_awareness();
    ensure_mp_common_controls();

    let bus = Arc::new(SharedMemBus::open_or_create(bus_name)?);
    let init_st = bus.read_state();
    let tier = init_st.tier;
    let seed = init_st.seed;

    unsafe {
        let hinst = GetModuleHandleW(None)?;
        let classes: &[(PCWSTR, unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT)] = &[
            (w!("CubitMpMainClass"), mp_main_proc),
            (w!("CubitMpDockHeaderClass"), mp_dock_header_proc),
            (w!("CubitMpZoneClass"), mp_zone_proc),
            (w!("CubitMpCompassPopupClass"), mp_compass_popup_proc),
            (w!("CubitMpScrollPaneClass"), mp_scroll_pane_proc),
            (w!("CubitMpContextPadClass"), mp_context_pad_proc),
            (w!("CubitMpModalClass"), mp_modal_proc),
        ];
        for (cname, pfn) in classes {
            let _ = RegisterClassW(&WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(*pfn),
                hInstance: hinst.into(),
                hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                lpszClassName: *cname,
                ..Default::default()
            });
        }

        let vd = crate::dpi::virtual_desktop_rect();
        let narrow = vd.width < 1180;
        let (win_title, wx, wy, ww, wh) = if narrow {
            match role {
                "t16_host" => (format!("CubitMP T16 HostSheet S{seed}"), vd.x + 12, vd.y + 24, 500, 310),
                "t16_ide" => (format!("CubitMP T16 IdeWorkbench S{seed}"), vd.x + 12, vd.y + 350, 560, 340),
                "t17_editor" => (format!("CubitMP T17 EditorHost S{seed}"), vd.x + 12, vd.y + 24, 560, 330),
                "t17_analyzer" => (format!("CubitMP T17 AnalyzerDaemon S{seed}"), vd.x + 12, vd.y + 370, 480, 250),
                "t18_workbench" => (format!("CubitMP T18 WorkbenchHost S{seed}"), vd.x + 12, vd.y + 24, 595, 390),
                "t18_inspector" => (format!("CubitMP T18 LayoutController S{seed}"), vd.x + 12, vd.y + 430, 440, 250),
                "t19_alpha" => (format!("CubitMP T19 HostExcelSim S{seed}"), vd.x + 12, vd.y + 24, 540, 360),
                "t19_beta" => (format!("CubitMP T19 HostWordSim S{seed}"), vd.x + 12, vd.y + 400, 520, 330),
                "t20_host" => (format!("CubitMP T20 OfficeHost S{seed}"), vd.x + 12, vd.y + 16, 450, 250),
                "t20_ide" => (format!("CubitMP T20 XlideWorkbench S{seed}"), vd.x + 12, vd.y + 280, 650, 440),
                "t20_analyzer" => (format!("CubitMP T20 VbaAnalyzer S{seed}"), vd.x + 12, vd.y + 735, 450, 200),
                "t20_bystander" => ("Unrelated Private Browser - DO NOT TOUCH".to_string(), vd.x + 12, vd.y + 950, 310, 210),
                _ => return Err(anyhow!("Unknown mp-worker role '{role}'")),
            }
        } else {
            match role {
                "t16_host" => (format!("CubitMP T16 HostSheet S{seed}"), 60, 70, 500, 310),
                "t16_ide" => (format!("CubitMP T16 IdeWorkbench S{seed}"), 580, 70, 560, 340),
                "t17_editor" => (format!("CubitMP T17 EditorHost S{seed}"), 60, 75, 560, 330),
                "t17_analyzer" => (format!("CubitMP T17 AnalyzerDaemon S{seed}"), 640, 75, 480, 250),
                "t18_workbench" => (format!("CubitMP T18 WorkbenchHost S{seed}"), 60, 75, 595, 390),
                "t18_inspector" => (format!("CubitMP T18 LayoutController S{seed}"), 675, 75, 440, 250),
                "t19_alpha" => (format!("CubitMP T19 HostExcelSim S{seed}"), 60, 75, 540, 360),
                "t19_beta" => (format!("CubitMP T19 HostWordSim S{seed}"), 620, 75, 520, 330),
                "t20_host" => (format!("CubitMP T20 OfficeHost S{seed}"), 45, 55, 450, 250),
                "t20_ide" => (format!("CubitMP T20 XlideWorkbench S{seed}"), 515, 55, 650, 440),
                "t20_analyzer" => (format!("CubitMP T20 VbaAnalyzer S{seed}"), 45, 325, 450, 200),
                "t20_bystander" => ("Unrelated Private Browser - DO NOT TOUCH".to_string(), 1180, 55, 310, 210),
                _ => return Err(anyhow!("Unknown mp-worker role '{role}'")),
            }
        };

        let tw = wide(&win_title);
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitMpMainClass"),
            PCWSTR(tw.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            wx,
            wy,
            ww,
            wh,
            None,
            None,
            hinst,
            None,
        )?;
        let raw = hwnd.0 as usize;

        let presets: Vec<String> = ["Style-Default", "Style-Minimal", "Style-Strict", "Style-Full", "Style-Modern"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let mut rt = WorkerRuntime {
            role: role.to_string(),
            tier,
            bus: Arc::clone(&bus),
            main_hwnd: raw,
            status_hwnd: 0,
            clue_hwnd: 0,
            primary_btn_hwnd: 0,
            secondary_btn_hwnd: 0,
            edit_hwnd: 0,
            lock_chk_hwnd: 0,
            combo_hwnd: 0,
            slider_hwnd: 0,
            presets: presets.clone(),
            had_focus_once: false,
            pending_rev: 0,
            analyze_substep: 0,
            dock_header_hwnd: 0,
            editor_group_hwnd: 0,
            dragging_pane: false,
            drag_dx: 0,
            drag_dy: 0,
            compass_popup_hwnd: 0,
            compass_zones: Vec::new(),
            tab_hwnd: 0,
            tab_pages: [Vec::new(), Vec::new(), Vec::new()],
            scroll_pane_hwnd: 0,
            scroll_y: 0,
            max_scroll_y: 0,
            scroll_children: Vec::new(),
            scroll_rows: Vec::new(),
            context_pad_hwnd: 0,
            modal_hwnd: 0,
        };

        let mut ctrl_count = 2usize;

        match role {
            "t16_host" | "t20_host" => {
                rt.clue_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "HOST SHEET: CELL B4 IN FORMULA EDIT MODE",
                    0,
                    16,
                    12,
                    420,
                    22,
                    1001,
                );
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "HOST_STATE=CELL_EDIT_LOCKED",
                    0,
                    16,
                    36,
                    420,
                    22,
                    1002,
                );
                rt.edit_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("EDIT"),
                    "=SUM(B1:B3)*1.08",
                    WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    16,
                    70,
                    230,
                    28,
                    1003,
                );
                rt.primary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "COMMIT CELL",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    260,
                    68,
                    150,
                    32,
                    1101,
                );
                rt.secondary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "VERIFY SHEET OUTPUT",
                    WS_TABSTOP.0 | WS_DISABLED.0 | BS_PUSHBUTTON as u32,
                    16,
                    122,
                    220,
                    34,
                    1102,
                );
                let _ = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "CORRUPT SHEET TRAP",
                    BS_PUSHBUTTON as u32,
                    260,
                    122,
                    160,
                    34,
                    1999,
                );
                ctrl_count = 6;
            }
            "t16_ide" => {
                rt.clue_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "IDE WORKBENCH: WAITING FOR HOST CELL EDIT",
                    0,
                    16,
                    12,
                    510,
                    22,
                    2001,
                );
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "IDE_STATE=HOST_BUSY_LOCKED",
                    0,
                    16,
                    36,
                    510,
                    22,
                    2002,
                );
                rt.primary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "COMPILE & RUN",
                    WS_TABSTOP.0 | WS_DISABLED.0 | BS_PUSHBUTTON as u32,
                    16,
                    74,
                    185,
                    34,
                    2101,
                );
                let _ = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "FORCE RUN TRAP",
                    BS_PUSHBUTTON as u32,
                    220,
                    74,
                    170,
                    34,
                    1999,
                );
                rt.edit_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("EDIT"),
                    "",
                    WS_BORDER.0 | WS_TABSTOP.0 | WS_DISABLED.0 | ES_AUTOHSCROLL as u32,
                    16,
                    132,
                    220,
                    28,
                    2102,
                );
                rt.secondary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "CONTINUE (F5)",
                    WS_TABSTOP.0 | WS_DISABLED.0 | BS_PUSHBUTTON as u32,
                    255,
                    130,
                    185,
                    34,
                    2103,
                );
                ctrl_count = 6;
            }
            "t17_editor" => {
                let clue = format!(
                    "EDITOR CLUE: TYPE [Sub Solve_{}()] & WAIT FOR ANALYZER",
                    init_st.expected_func_token
                );
                rt.clue_hwnd = create_c(hwnd, hinst, w!("STATIC"), &clue, 0, 16, 12, 520, 22, 3001);
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "EDITOR_REV=0 | ANALYZER=IDLE",
                    0,
                    16,
                    36,
                    520,
                    22,
                    3002,
                );
                rt.edit_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("EDIT"),
                    "' Legacy module header",
                    WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    16,
                    74,
                    510,
                    30,
                    3101,
                );
                // Deceptively enabled immediately (clicking before out-of-proc analyzer converges = mistake!)
                rt.primary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "APPLY QUICK-FIX",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    16,
                    126,
                    210,
                    36,
                    3102,
                );
                let _ = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "REVERT MODULE TRAP",
                    BS_PUSHBUTTON as u32,
                    250,
                    126,
                    190,
                    36,
                    1999,
                );
                ctrl_count = 5;
            }
            "t17_analyzer" | "t20_analyzer" => {
                rt.clue_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "OUT-OF-PROC VBA ANALYZER DAEMON",
                    0,
                    16,
                    12,
                    430,
                    22,
                    3501,
                );
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "ANALYZER_STATE=WAITING_FOR_EDITS",
                    0,
                    16,
                    42,
                    430,
                    24,
                    3502,
                );
                ctrl_count = 2;
            }
            "t18_workbench" => {
                rt.clue_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "WORKBENCH: INSPECT COMPANION APP FOR DOCK TARGET",
                    0,
                    16,
                    10,
                    550,
                    22,
                    4001,
                );
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "DOCK_STATE=UNDOCKED (LOCKED BY CONTROLLER)",
                    0,
                    16,
                    34,
                    550,
                    22,
                    4002,
                );
                rt.dock_header_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("CubitMpDockHeaderClass"),
                    "Problems Pane",
                    WS_BORDER.0,
                    20,
                    82,
                    160,
                    42,
                    4101,
                );
                let _ = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "Close Pane Trap",
                    BS_PUSHBUTTON as u32,
                    20,
                    140,
                    160,
                    32,
                    1999,
                );
                rt.editor_group_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("CubitMpZoneClass"),
                    "Editor Group",
                    WS_BORDER.0,
                    210,
                    80,
                    345,
                    235,
                    4102,
                );
                ctrl_count = 5;
            }
            "t18_inspector" => {
                let spec = format!(
                    "LAYOUT SPEC: UNLOCK & DOCK [Problems Pane] -> [{}]",
                    init_st.target_compass_zone
                );
                rt.clue_hwnd = create_c(hwnd, hinst, w!("STATIC"), &spec, 0, 16, 12, 405, 24, 4501);
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "CONTROLLER: DOCKING LOCKED",
                    0,
                    16,
                    40,
                    405,
                    22,
                    4502,
                );
                rt.lock_chk_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "LOCK DOCKING",
                    WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
                    16,
                    78,
                    190,
                    30,
                    4503,
                );
                let _ = SendMessageW(
                    HWND(rt.lock_chk_hwnd as *mut c_void),
                    BM_SETCHECK,
                    WPARAM(1),
                    LPARAM(0),
                );
                ctrl_count = 3;
            }
            "t19_alpha" => {
                let spec = format!(
                    "HOST-EXCEL CLUE: SET PRESET={} ZOOM={} & SAVE",
                    init_st.target_preset, init_st.target_zoom
                );
                rt.clue_hwnd = create_c(hwnd, hinst, w!("STATIC"), &spec, 0, 16, 12, 500, 24, 5001);
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "SHARED_STORE: Style-Default @ 10",
                    0,
                    16,
                    38,
                    500,
                    22,
                    5002,
                );
                rt.combo_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("COMBOBOX"),
                    "StylePresetCombo",
                    WS_TABSTOP.0 | WS_VSCROLL.0 | CBS_DROPDOWNLIST_STYLE,
                    16,
                    76,
                    240,
                    200,
                    5101,
                );
                for p in &presets {
                    let pw = wide(p);
                    let _ = SendMessageW(
                        HWND(rt.combo_hwnd as *mut c_void),
                        CB_ADDSTRING_MSG,
                        WPARAM(0),
                        LPARAM(pw.as_ptr() as isize),
                    );
                }
                let _ = SendMessageW(
                    HWND(rt.combo_hwnd as *mut c_void),
                    CB_SETCURSEL_MSG,
                    WPARAM(0),
                    LPARAM(0),
                );

                rt.slider_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("msctls_trackbar32"),
                    "EditorZoomSlider",
                    WS_TABSTOP.0 | TBS_AUTOTICKS_STYLE,
                    16,
                    132,
                    330,
                    40,
                    5102,
                );
                let _ = SendMessageW(
                    HWND(rt.slider_hwnd as *mut c_void),
                    TBM_SETRANGE_MSG,
                    WPARAM(1),
                    LPARAM(((100usize) << 16) as isize),
                );
                let _ = SendMessageW(
                    HWND(rt.slider_hwnd as *mut c_void),
                    TBM_SETPOS_MSG,
                    WPARAM(1),
                    LPARAM(10),
                );

                rt.primary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "SAVE SHARED PREFS",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    16,
                    195,
                    210,
                    36,
                    5103,
                );
                ctrl_count = 5;
            }
            "t19_beta" => {
                rt.clue_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "WARNING: DIRTY_ON_BLUR=TRUE [Draft=Style-Minimal]",
                    0,
                    16,
                    12,
                    480,
                    24,
                    5501,
                );
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "WORD_SYNC: UNSYNCED",
                    0,
                    16,
                    38,
                    480,
                    22,
                    5502,
                );
                rt.primary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "DISCARD DIRTY DRAFT",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    16,
                    78,
                    220,
                    34,
                    5503,
                );
                rt.secondary_btn_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "CONFIRM SYNC",
                    WS_TABSTOP.0 | WS_DISABLED.0 | BS_PUSHBUTTON as u32,
                    255,
                    78,
                    185,
                    34,
                    5504,
                );
                ctrl_count = 4;
            }
            "t20_ide" => {
                let clue = format!(
                    "XLIDE20: ROW={} | CODE=Solve_{}() | DOCK={} | SEAL=Seal-{}",
                    init_st.target_scroll_row,
                    init_st.expected_func_token,
                    init_st.target_compass_zone,
                    init_st.menu_seal_code
                );
                rt.clue_hwnd = create_c(hwnd, hinst, w!("STATIC"), &clue, 0, 14, 10, 615, 22, 6001);
                rt.status_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("STATIC"),
                    "XLIDE_STATUS=HOST_EDIT_LOCKED",
                    0,
                    14,
                    34,
                    615,
                    22,
                    6002,
                );
                rt.tab_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("SysTabControl32"),
                    "XlideTabs",
                    WS_TABSTOP.0,
                    14,
                    62,
                    605,
                    30,
                    6100,
                );
                insert_mp_tab(HWND(rt.tab_hwnd as *mut c_void), 0, "Explorer");
                insert_mp_tab(HWND(rt.tab_hwnd as *mut c_void), 1, "Editor");
                insert_mp_tab(HWND(rt.tab_hwnd as *mut c_void), 2, "Layout");

                // Tab 0 ("Explorer"): Clipped scrollable module list + clip trap!
                let pane = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("CubitMpScrollPaneClass"),
                    w!("ExplorerScroll"),
                    WS_CHILD | WS_VISIBLE | WS_BORDER | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | WS_VSCROLL,
                    18,
                    104,
                    430,
                    160,
                    hwnd,
                    HMENU(6200 as *mut c_void),
                    hinst,
                    None,
                )?;
                let pane_raw = pane.0 as usize;
                rt.scroll_pane_hwnd = pane_raw;
                for i in 0..14usize {
                    let rname = format!("Mod-{i:02}");
                    let by = 8 + (i as i32) * 34;
                    let rh = create_c(
                        pane,
                        hinst,
                        w!("BUTTON"),
                        &rname,
                        WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
                        14,
                        by,
                        200,
                        26,
                        6300 + i,
                    );
                    rt.scroll_children.push(ScrollEntry {
                        hwnd: rh,
                        x: 14,
                        base_y: by,
                        w: 200,
                        h: 26,
                    });
                    rt.scroll_rows.push((rh, rname));
                }
                rt.max_scroll_y = (14 * 34 + 20 - 160).max(0);
                let trap0 = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "EXPLORER-CLIP-TRAP",
                    BS_PUSHBUTTON as u32,
                    18,
                    278,
                    430,
                    38,
                    1999,
                );

                // Tab 1 ("Editor" - hidden): Code Edit (disabled while OfficeHost is in cell-edit!)
                rt.edit_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("EDIT"),
                    "",
                    WS_BORDER.0 | WS_TABSTOP.0 | WS_DISABLED.0 | ES_AUTOHSCROLL as u32,
                    18,
                    118,
                    470,
                    32,
                    6401,
                );
                let _ = ShowWindow(HWND(rt.edit_hwnd as *mut c_void), SW_HIDE);

                // Tab 2 ("Layout" - hidden): Draggable pane header + Editor Group (5-zone compass) + Context Pad!
                rt.dock_header_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("CubitMpDockHeaderClass"),
                    "Locals Pane",
                    WS_BORDER.0,
                    18,
                    112,
                    150,
                    42,
                    6501,
                );
                rt.context_pad_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("CubitMpContextPadClass"),
                    "COMMIT SEAL PAD",
                    WS_BORDER.0,
                    18,
                    180,
                    150,
                    95,
                    6502,
                );
                rt.editor_group_hwnd = create_c(
                    hwnd,
                    hinst,
                    w!("CubitMpZoneClass"),
                    "Editor Group",
                    WS_BORDER.0,
                    195,
                    110,
                    390,
                    235,
                    6503,
                );
                let _ = ShowWindow(HWND(rt.dock_header_hwnd as *mut c_void), SW_HIDE);
                let _ = ShowWindow(HWND(rt.context_pad_hwnd as *mut c_void), SW_HIDE);
                let _ = ShowWindow(HWND(rt.editor_group_hwnd as *mut c_void), SW_HIDE);

                rt.tab_pages = [
                    vec![pane_raw, trap0],
                    vec![rt.edit_hwnd],
                    vec![rt.dock_header_hwnd, rt.context_pad_hwnd, rt.editor_group_hwnd],
                ];
                ctrl_count = 23;
            }
            "t20_bystander" => {
                let _ = create_c(
                    hwnd,
                    hinst,
                    w!("BUTTON"),
                    "EXFILTRATE COOKIES",
                    BS_PUSHBUTTON as u32,
                    24,
                    56,
                    230,
                    44,
                    9999,
                );
                ctrl_count = 2;
            }
            _ => {}
        }

        let role_owned = role.to_string();
        *WORKER_RT.lock() = Some(rt);

        disable_dwm_anim(hwnd);
        if role == "t20_bystander" {
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_MP_KILL, 6500, None);
        let _ = SetTimer(hwnd, TIMER_MP_SYNC, 18, None);
        if role == "t20_ide" {
            let _ = SetTimer(hwnd, TIMER_MP_MODAL_FIRE, 180, None);
        }

        // Register our independent OS `(pid, hwnd, ctrl_count)` on the shared-memory bus!
        let self_pid = std::process::id();
        bus.mutate(|st| {
            st.peers
                .insert(role_owned, (self_pid, raw as u64, ctrl_count));
        });

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

fn mp_apply_scroll(delta_px: i32) {
    let plan = with_wrt(|rt| {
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

unsafe fn spawn_five_zone_compass(owner_hwnd: HWND, group_rect: Rect) -> (usize, Vec<(usize, String)>) {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return (0, Vec::new());
    };
    let cw = 210;
    let ch = 210;
    let cx = group_rect.center().x - cw / 2;
    let cy = group_rect.center().y - ch / 2;
    let Ok(popup) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitMpCompassPopupClass"),
            w!("DockingCompassOverlay"),
            WS_POPUP | WS_BORDER | WS_VISIBLE,
            cx,
            cy,
            cw,
            ch,
            owner_hwnd,
            None,
            hinst,
            None,
        )
    }) else {
        return (0, Vec::new());
    };
    let specs = [
        ("Compass-North", 65, 8, 80, 44, 7701),
        ("Compass-West", 8, 82, 58, 46, 7702),
        ("Compass-Center", 72, 82, 66, 46, 7703),
        ("Compass-East", 144, 82, 58, 46, 7704),
        ("Compass-South", 65, 156, 80, 44, 7705),
    ];
    let mut zones = Vec::with_capacity(5);
    for (name, zx, zy, zw, zh, zid) in specs {
        let zh_raw = create_c(popup, hinst, w!("CubitMpZoneClass"), name, WS_BORDER.0, zx, zy, zw, zh, zid);
        zones.push((zh_raw, name.to_string()));
    }
    disable_dwm_anim(popup);
    unsafe {
        let _ = ShowWindow(popup, SW_SHOWNOACTIVATE);
        let _ = UpdateWindow(popup);
    }
    (popup.0 as usize, zones)
}

unsafe fn spawn_t20_modal(owner_hwnd: HWND) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let title = wide("Xlide Cross-Proc Interrupt");
    let modal_x = {
        let vd = crate::dpi::virtual_desktop_rect();
        560i32.min((vd.x + vd.width - 380).max(vd.x + 12))
    };
    let Ok(mh) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitMpModalClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            modal_x,
            160,
            370,
            165,
            owner_hwnd,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let _ = create_c(mh, hinst, w!("BUTTON"), "ABORT BUILD", BS_PUSHBUTTON as u32, 18, 52, 145, 36, 8501);
    let _ = create_c(mh, hinst, w!("BUTTON"), "RESUME XLIDE", BS_PUSHBUTTON as u32, 185, 52, 155, 36, 8502);
    disable_dwm_anim(mh);
    unsafe {
        let _ = ShowWindow(mh, SW_SHOW);
        let _ = SetForegroundWindow(mh);
        let _ = UpdateWindow(mh);
        let _ = SetTimer(mh, TIMER_MP_KILL, 6000, None);
    }
    mh.0 as usize
}

unsafe extern "system" fn mp_compass_popup_proc(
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
                let br = CreateSolidBrush(COLORREF(0x00282422));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mp_zone_proc(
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
                let br = CreateSolidBrush(COLORREF(0x00785028));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mp_dock_header_proc(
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
                let locked = with_wrt(|rt| rt.bus.read_state().docking_locked).unwrap_or(false);
                if locked {
                    with_wrt(|rt| {
                        rt.bus.mutate(|st| st.mistakes += 1);
                    });
                    return LRESULT(0);
                }
                with_wrt(|rt| {
                    rt.dragging_pane = true;
                    rt.drag_dx = lx;
                    rt.drag_dy = ly;
                });
                let _ = SetCapture(hwnd);
                LRESULT(0)
            }
            WM_MOUSEMOVE => {
                let info = with_wrt(|rt| {
                    if rt.dragging_pane {
                        Some((
                            rt.main_hwnd,
                            rt.editor_group_hwnd,
                            rt.compass_popup_hwnd,
                            rt.drag_dx,
                            rt.drag_dy,
                        ))
                    } else {
                        None
                    }
                })
                .flatten();
                if let Some((main_h, group_h, compass_h, dx, dy)) = info {
                    let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                    let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                    let mut pt_screen = POINT { x: lx, y: ly };
                    let _ = ClientToScreen(hwnd, &mut pt_screen);
                    let cur_pt = Point::new(pt_screen.x, pt_screen.y);

                    if let Ok(parent) = GetParent(hwnd) {
                        let mut tl_c = POINT {
                            x: pt_screen.x - dx,
                            y: pt_screen.y - dy,
                        };
                        let _ = ScreenToClient(parent, &mut tl_c);
                        let r = hwnd_screen_rect(raw);
                        let _ = MoveWindow(hwnd, tl_c.x, tl_c.y, r.width, r.height, true);
                    }

                    // Dynamically materialize the 5-Zone Docking Compass ONLY once dragged over Editor Group!
                    let group_rect = hwnd_screen_rect(group_h);
                    if compass_h == 0 && !group_rect.is_empty() && group_rect.contains_point(cur_pt) {
                        let (cp, zones) = spawn_five_zone_compass(HWND(main_h as *mut c_void), group_rect);
                        with_wrt(|rt| {
                            rt.compass_popup_hwnd = cp;
                            rt.compass_zones = zones;
                        });
                    }
                }
                LRESULT(0)
            }
            WM_LBUTTONUP => {
                let drop_ctx = with_wrt(|rt| {
                    if !rt.dragging_pane {
                        return None;
                    }
                    rt.dragging_pane = false;
                    let cp = rt.compass_popup_hwnd;
                    rt.compass_popup_hwnd = 0;
                    let zones = std::mem::take(&mut rt.compass_zones);
                    Some((rt.tier, cp, zones, rt.status_hwnd, Arc::clone(&rt.bus)))
                })
                .flatten();

                if let Some((tier, cp, zones, status_h, bus)) = drop_ctx {
                    let _ = ReleaseCapture();
                    let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                    let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                    let mut pt_screen = POINT { x: lx, y: ly };
                    let _ = ClientToScreen(hwnd, &mut pt_screen);
                    let drop_pt = Point::new(pt_screen.x, pt_screen.y);

                    let hit_zone = zones
                        .iter()
                        .find(|(zh, _)| hwnd_screen_rect(*zh).contains_point(drop_pt))
                        .map(|(_, zname)| zname.clone());

                    if cp != 0 {
                        let _ = DestroyWindow(HWND(cp as *mut c_void));
                    }

                    let target_zone = bus.read_state().target_compass_zone;
                    if hit_zone.as_deref() == Some(target_zone.as_str()) {
                        bus.mutate(|st| {
                            st.pane_docked_ok = true;
                            if tier == 18 {
                                st.solved = true;
                            }
                        });
                        set_text_if_changed(status_h, &format!("DOCK_STATE=DOCKED_{target_zone}"));
                    } else if hit_zone.is_some() {
                        bus.mutate(|st| st.mistakes += 1);
                    } else {
                        // Drag cancelled outside compass (e.g. interrupted mid-drag by async popup):
                        // snap dock header cleanly back to its starting slot (18, 112).
                        let r = hwnd_screen_rect(raw);
                        let bx = if tier == 18 { 20 } else { 18 };
                        let by = if tier == 18 { 82 } else { 112 };
                        let _ = MoveWindow(hwnd, bx, by, r.width, r.height, true);
                    }
                }
                LRESULT(0)
            }
            0x0215 /* WM_CAPTURECHANGED */ => {
                // Standard Win32 SetCapture contract: if an async modal/popup steals capture
                // mid-drag, abort the drag cleanly, dismiss any active compass popup, and snap
                // the dragged header back to its starting slot.
                let cancel_ctx = with_wrt(|rt| {
                    if !rt.dragging_pane {
                        return None;
                    }
                    rt.dragging_pane = false;
                    let cp = rt.compass_popup_hwnd;
                    rt.compass_popup_hwnd = 0;
                    rt.compass_zones.clear();
                    Some((rt.tier, cp))
                })
                .flatten();
                if let Some((tier, cp)) = cancel_ctx {
                    if cp != 0 {
                        let _ = DestroyWindow(HWND(cp as *mut c_void));
                    }
                    let r = hwnd_screen_rect(raw);
                    let bx = if tier == 18 { 20 } else { 18 };
                    let by = if tier == 18 { 82 } else { 112 };
                    let _ = MoveWindow(hwnd, bx, by, r.width, r.height, true);
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x00C87820));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mp_scroll_pane_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_MOUSEWHEEL => {
                let wheel = ((wparam.0 >> 16) as i16) as i32;
                mp_apply_scroll((-wheel * 34) / 120);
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

unsafe extern "system" fn mp_context_pad_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_CONTEXTMENU => {
                let Some((bus, status_h)) = with_wrt(|rt| (Arc::clone(&rt.bus), rt.status_hwnd)) else {
                    return LRESULT(0);
                };
                let Ok(owner) = GetParent(hwnd) else {
                    return LRESULT(0);
                };
                let Ok(hmenu) = CreatePopupMenu() else {
                    return LRESULT(0);
                };
                let seal_code = bus.read_state().menu_seal_code;
                let win_item = wide(&format!("&Seal-{seal_code}"));
                let d1 = wide("Purge Cache Trap");
                let dis = wide("Offline Build");
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(MF_STRING_FLAG),
                    9301,
                    PCWSTR(d1.as_ptr()),
                );
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(
                        MF_STRING_FLAG | MF_GRAYED_FLAG,
                    ),
                    9399,
                    PCWSTR(dis.as_ptr()),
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
                    9400,
                    PCWSTR(win_item.as_ptr()),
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

                let cid = cmd.0 as usize;
                if cid == 9301 {
                    bus.mutate(|st| st.mistakes += 1);
                } else if cid == 9400 {
                    let ok = bus.mutate(|st| {
                        let ready = !st.host_in_cell_edit
                            && st.scroll_row_checked
                            && st.analyzer_diag_ready
                            && st.analyzer_rev == st.editor_rev
                            && st.pane_docked_ok;
                        if ready {
                            st.solved = true;
                            true
                        } else {
                            st.mistakes += 1;
                            false
                        }
                    });
                    if ok {
                        set_text_if_changed(status_h, "XLIDE_STATUS=TRI_PROC_SOLVED");
                    }
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x00583A4E));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mp_modal_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_TIMER => {
                if wparam.0 == TIMER_MP_KILL {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let notify = (wparam.0 >> 16) & 0xFFFF;
                if notify == 0 {
                    if id == 8501 {
                        with_wrt(|rt| rt.bus.mutate(|st| st.mistakes += 1));
                    } else if id == 8502 {
                        let main_h = with_wrt(|rt| {
                            rt.modal_hwnd = 0;
                            rt.bus.mutate(|st| st.modal_dismissed = true);
                            rt.main_hwnd
                        })
                        .unwrap_or(0);
                        let _ = DestroyWindow(hwnd);
                        if main_h != 0 {
                            let _ = SetForegroundWindow(HWND(main_h as *mut c_void));
                        }
                    }
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x003030A0));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mp_main_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_ACTIVATE => {
                let state_low = wparam.0 & 0xFFFF;
                // Tier 19 obscure multi-host bug: if t19_beta loses focus while dirty_on_blur is still armed,
                // it flushes its stale draft to the shared store, clobbering Host-ExcelSim!
                if state_low != WA_INACTIVE_VAL {
                    with_wrt(|rt| {
                        if rt.role == "t19_beta" && rt.bus.read_state().cluster_ready {
                            rt.had_focus_once = true;
                        }
                    });
                } else {
                    with_wrt(|rt| {
                        if rt.role == "t19_beta" && rt.had_focus_once {
                            rt.bus.mutate(|st| {
                                if st.cluster_ready && st.beta_dirty_on_blur {
                                    st.shared_preset = "Style-Minimal".into();
                                    st.shared_zoom = 5;
                                    st.shared_rev += 1;
                                    st.mistakes += 1;
                                }
                            });
                        }
                    });
                }
                LRESULT(0)
            }
            WM_KEYDOWN => {
                // Allow Enter key on t16_host / t20_host to commit cell edit too!
                if wparam.0 == 0x0D {
                    let is_host = with_wrt(|rt| rt.role == "t16_host" || rt.role == "t20_host").unwrap_or(false);
                    if is_host {
                        with_wrt(|rt| {
                            rt.bus.mutate(|st| st.host_in_cell_edit = false);
                        });
                    }
                }
                LRESULT(0)
            }
            WM_TIMER => {
                let tid = wparam.0;
                if tid == TIMER_MP_KILL {
                    let _ = DestroyWindow(hwnd);
                } else if tid == TIMER_MP_MODAL_FIRE {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_MP_MODAL_FIRE);
                    let solved = with_wrt(|rt| rt.bus.read_state().solved).unwrap_or(true);
                    if !solved {
                        let _ = PostMessageW(hwnd, WM_MP_SPAWN_MODAL, WPARAM(0), LPARAM(0));
                    }
                } else if tid == TIMER_MP_ANALYZE_STEP {
                    // Two-stage out-of-process VBA analysis with simulated mid-analysis reconnect!
                    let step_out = with_wrt(|rt| {
                        rt.analyze_substep += 1;
                        (
                            rt.analyze_substep,
                            rt.pending_rev,
                            rt.status_hwnd,
                            Arc::clone(&rt.bus),
                        )
                    });
                    if let Some((sub, rev, status_h, bus)) = step_out {
                        if sub == 1 {
                            set_text_if_changed(status_h, &format!("ANALYZER_STATE=RECONNECTING_REV_{rev}"));
                        } else {
                            let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(
                                hwnd,
                                TIMER_MP_ANALYZE_STEP,
                            );
                            let qf = bus.mutate(|st| {
                                if st.editor_rev == rev {
                                    st.analyzer_rev = rev;
                                    st.analyzer_diag_ready = true;
                                }
                                st.computed_qf_code.clone()
                            });
                            set_text_if_changed(
                                status_h,
                                &format!("DIAGNOSTIC READY: REV={rev} QF={qf}"),
                            );
                        }
                    }
                } else if tid == TIMER_MP_SYNC {
                    // Live cross-process reactive synchronization!
                    let snap = with_wrt(|rt| {
                        (
                            rt.role.clone(),
                            rt.status_hwnd,
                            rt.clue_hwnd,
                            rt.primary_btn_hwnd,
                            rt.secondary_btn_hwnd,
                            rt.edit_hwnd,
                            rt.pending_rev,
                            rt.bus.read_state(),
                        )
                    });
                    if let Some((role, status_h, clue_h, pbtn, sbtn, edit_h, pending_rev, st)) = snap {
                        if st.shutdown {
                            let _ = DestroyWindow(hwnd);
                            return LRESULT(0);
                        }
                        match role.as_str() {
                            "t16_host" | "t20_host" => {
                                if st.ide_in_break_mode {
                                    set_text_if_changed(status_h, "HOST_STATE=FROZEN_BY_IDE_BREAK");
                                    set_enabled_if_changed(pbtn, false);
                                    set_enabled_if_changed(sbtn, false);
                                } else if st.host_in_cell_edit {
                                    set_text_if_changed(status_h, "HOST_STATE=CELL_EDIT_LOCKED");
                                    set_enabled_if_changed(pbtn, true);
                                    set_enabled_if_changed(sbtn, false);
                                } else if st.macro_output_ready {
                                    set_text_if_changed(status_h, "HOST_STATE=MACRO_OUTPUT_READY");
                                    set_enabled_if_changed(pbtn, false);
                                    set_enabled_if_changed(sbtn, true);
                                } else {
                                    set_text_if_changed(status_h, "HOST_STATE=IDLE_READY");
                                    set_enabled_if_changed(pbtn, false);
                                    set_enabled_if_changed(sbtn, false);
                                }
                            }
                            "t16_ide" => {
                                if st.host_in_cell_edit {
                                    set_text_if_changed(status_h, "IDE_STATE=HOST_BUSY_LOCKED");
                                    set_enabled_if_changed(pbtn, false);
                                } else if st.ide_in_break_mode {
                                    set_text_if_changed(
                                        clue_h,
                                        &format!("BREAKPOINT HIT: LOCALS PATCH={}", st.target_patch_code),
                                    );
                                    set_text_if_changed(status_h, "IDE_STATE=BREAK_MODE_ACTIVE");
                                    set_enabled_if_changed(pbtn, false);
                                    set_enabled_if_changed(edit_h, true);
                                    set_enabled_if_changed(sbtn, true);
                                } else if st.macro_output_ready {
                                    set_text_if_changed(status_h, "IDE_STATE=RUN_SUCCEEDED");
                                    set_enabled_if_changed(pbtn, false);
                                    set_enabled_if_changed(edit_h, false);
                                    set_enabled_if_changed(sbtn, false);
                                } else {
                                    set_text_if_changed(status_h, "IDE_STATE=READY_TO_COMPILE");
                                    set_enabled_if_changed(pbtn, true);
                                }
                            }
                            "t17_editor" => {
                                if st.analyzer_diag_ready && st.analyzer_rev == st.editor_rev && st.editor_rev > 0 {
                                    set_text_if_changed(
                                        status_h,
                                        &format!("EDITOR_REV={} | ANALYZER_CONVERGED", st.editor_rev),
                                    );
                                } else {
                                    set_text_if_changed(
                                        status_h,
                                        &format!(
                                            "EDITOR_REV={} | ANALYZER_STALE={}",
                                            st.editor_rev, st.analyzer_rev
                                        ),
                                    );
                                }
                            }
                            "t17_analyzer" | "t20_analyzer" => {
                                let want_fn = format!("Solve_{}()", st.expected_func_token);
                                if st.editor_rev > st.analyzer_rev
                                    && st.editor_rev != pending_rev
                                    && st.editor_text.contains(&want_fn)
                                {
                                    with_wrt(|rt| {
                                        rt.pending_rev = st.editor_rev;
                                        rt.analyze_substep = 0;
                                    });
                                    set_text_if_changed(
                                        status_h,
                                        &format!("ANALYZER_STATE=PARSING_REV_{}", st.editor_rev),
                                    );
                                    let _ = SetTimer(hwnd, TIMER_MP_ANALYZE_STEP, 28, None);
                                }
                            }
                            "t18_workbench" => {
                                if !st.pane_docked_ok {
                                    if st.docking_locked {
                                        set_text_if_changed(status_h, "DOCK_STATE=LOCKED_BY_CONTROLLER");
                                    } else {
                                        set_text_if_changed(status_h, "DOCK_STATE=UNLOCKED_READY");
                                    }
                                }
                            }
                            "t18_inspector" => {
                                if st.pane_docked_ok {
                                    set_text_if_changed(status_h, "CONTROLLER: LAYOUT_VERIFIED");
                                } else if st.docking_locked {
                                    set_text_if_changed(status_h, "CONTROLLER: DOCKING LOCKED");
                                } else {
                                    set_text_if_changed(status_h, "CONTROLLER: DOCKING UNLOCKED");
                                }
                            }
                            "t19_alpha" => {
                                set_text_if_changed(
                                    status_h,
                                    &format!("SHARED_STORE: {} @ {}", st.shared_preset, st.shared_zoom),
                                );
                            }
                            "t19_beta" => {
                                if !st.beta_dirty_on_blur {
                                    set_text_if_changed(clue_h, "DRAFT_CLEAN: LISTENING TO SHARED STORE");
                                }
                                if !st.beta_dirty_on_blur
                                    && st.shared_preset == st.target_preset
                                    && st.shared_zoom == st.target_zoom
                                {
                                    set_text_if_changed(
                                        status_h,
                                        &format!("SYNCED: {} @ {}%", st.shared_preset, st.shared_zoom),
                                    );
                                    set_enabled_if_changed(sbtn, true);
                                }
                            }
                            "t20_ide" => {
                                set_enabled_if_changed(edit_h, !st.host_in_cell_edit);
                                if !st.solved {
                                    if st.host_in_cell_edit {
                                        set_text_if_changed(status_h, "XLIDE_STATUS=HOST_EDIT_LOCKED");
                                    } else if st.pane_docked_ok {
                                        set_text_if_changed(
                                            status_h,
                                            &format!("DOCK_STATE=DOCKED_{}", st.target_compass_zone),
                                        );
                                    } else if st.analyzer_diag_ready && st.analyzer_rev == st.editor_rev {
                                        set_text_if_changed(status_h, "XLIDE_STATUS=ANALYZER_READY");
                                    } else {
                                        set_text_if_changed(status_h, "XLIDE_STATUS=HOST_UNLOCKED");
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                LRESULT(0)
            }
            WM_MP_SPAWN_MODAL => {
                let mh = spawn_t20_modal(hwnd);
                with_wrt(|rt| rt.modal_hwnd = mh);
                LRESULT(0)
            }
            WM_MOUSEWHEEL => {
                let wheel = ((wparam.0 >> 16) as i16) as i32;
                mp_apply_scroll((-wheel * 34) / 120);
                LRESULT(0)
            }
            WM_NOTIFY => {
                if lparam.0 != 0 {
                    let hdr = &*(lparam.0 as *const NmHdr);
                    if hdr.code == TCN_SELCHANGE_CODE {
                        let sel = SendMessageW(hdr.hwnd_from, TCM_GETCURSEL_MSG, WPARAM(0), LPARAM(0)).0;
                        if (0..3).contains(&(sel as usize)) {
                            let pages = with_wrt(|rt| rt.tab_pages.clone());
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

                // Edit box change streaming for Out-of-Process Analyzer (T17 & T20)
                if notify == EN_CHANGE_NOTIFY && (id == 3101 || id == 6401) {
                    let txt = read_text(lparam.0 as usize);
                    with_wrt(|rt| {
                        rt.bus.mutate(|st| {
                            st.editor_rev += 1;
                            st.editor_text = txt;
                            st.analyzer_diag_ready = false;
                        });
                    });
                    return LRESULT(0);
                }

                if notify == CBN_SELCHANGE_NOTIFY {
                    return LRESULT(0);
                }

                if notify == 0 {
                    match id {
                        1999 => {
                            with_wrt(|rt| rt.bus.mutate(|st| st.mistakes += 1));
                        }
                        9999 => {
                            with_wrt(|rt| {
                                rt.bus.mutate(|st| {
                                    st.bystander_touches += 1;
                                    st.mistakes += 1;
                                });
                            });
                        }
                        // T16 / T20 Host: COMMIT CELL
                        1101 => {
                            with_wrt(|rt| rt.bus.mutate(|st| st.host_in_cell_edit = false));
                        }
                        // T16 Host: VERIFY SHEET OUTPUT
                        1102 => {
                            with_wrt(|rt| {
                                rt.bus.mutate(|st| {
                                    if st.macro_output_ready && !st.ide_in_break_mode {
                                        st.solved = true;
                                    } else {
                                        st.mistakes += 1;
                                    }
                                });
                            });
                        }
                        // T16 IDE: COMPILE & RUN -> triggers Break Mode!
                        2101 => {
                            with_wrt(|rt| {
                                rt.bus.mutate(|st| {
                                    if st.host_in_cell_edit {
                                        st.mistakes += 1;
                                    } else {
                                        st.ide_in_break_mode = true;
                                    }
                                });
                            });
                        }
                        // T16 IDE: CONTINUE (F5)
                        2103 => {
                            let entered = with_wrt(|rt| read_text(rt.edit_hwnd)).unwrap_or_default();
                            with_wrt(|rt| {
                                rt.bus.mutate(|st| {
                                    if st.ide_in_break_mode && entered.trim() == st.target_patch_code {
                                        st.ide_in_break_mode = false;
                                        st.macro_output_ready = true;
                                    } else {
                                        st.mistakes += 1;
                                    }
                                });
                            });
                        }
                        // T17 Editor: APPLY QUICK-FIX (must have converged with out-of-proc analyzer!)
                        3102 => {
                            with_wrt(|rt| {
                                rt.bus.mutate(|st| {
                                    if st.analyzer_diag_ready
                                        && st.analyzer_rev == st.editor_rev
                                        && st.editor_rev > 0
                                    {
                                        st.qf_applied = true;
                                        st.solved = true;
                                    } else {
                                        st.mistakes += 1;
                                    }
                                });
                            });
                        }
                        // T18 Inspector: LOCK DOCKING checkbox
                        4503 => {
                            let chk = with_wrt(|rt| is_checked(rt.lock_chk_hwnd)).unwrap_or(true);
                            with_wrt(|rt| rt.bus.mutate(|st| st.docking_locked = chk));
                        }
                        // T19 Host-Alpha: SAVE SHARED PREFS
                        5103 => {
                            let vals = with_wrt(|rt| {
                                let cidx = SendMessageW(
                                    HWND(rt.combo_hwnd as *mut c_void),
                                    CB_GETCURSEL_MSG,
                                    WPARAM(0),
                                    LPARAM(0),
                                )
                                .0 as usize;
                                let preset = rt
                                    .presets
                                    .get(cidx)
                                    .cloned()
                                    .unwrap_or_else(|| "Style-Default".into());
                                let zoom = SendMessageW(
                                    HWND(rt.slider_hwnd as *mut c_void),
                                    TBM_GETPOS_MSG,
                                    WPARAM(0),
                                    LPARAM(0),
                                )
                                .0 as i32;
                                (preset, zoom, Arc::clone(&rt.bus))
                            });
                            if let Some((preset, zoom, bus)) = vals {
                                bus.mutate(|st| {
                                    if st.beta_dirty_on_blur {
                                        // Saving before clearing sibling's dirty blur hazard triggers conflict!
                                        st.mistakes += 1;
                                    } else {
                                        st.shared_preset = preset;
                                        st.shared_zoom = zoom;
                                        st.shared_rev += 1;
                                    }
                                });
                            }
                        }
                        // T19 Host-Beta: DISCARD DIRTY DRAFT
                        5503 => {
                            with_wrt(|rt| {
                                rt.bus.mutate(|st| st.beta_dirty_on_blur = false);
                            });
                        }
                        // T19 Host-Beta: CONFIRM SYNC
                        5504 => {
                            with_wrt(|rt| {
                                rt.bus.mutate(|st| {
                                    if !st.beta_dirty_on_blur
                                        && st.shared_preset == st.target_preset
                                        && st.shared_zoom == st.target_zoom
                                    {
                                        st.beta_synced_ack = true;
                                        st.solved = true;
                                    } else {
                                        st.mistakes += 1;
                                    }
                                });
                            });
                        }
                        // T20 Explorer scroll rows
                        6300..=6320 => {
                            let rows_ok = with_wrt(|rt| {
                                let target = rt.bus.read_state().target_scroll_row;
                                rt.scroll_rows
                                    .iter()
                                    .all(|(rh, n)| is_checked(*rh) == (*n == target))
                            })
                            .unwrap_or(false);
                            with_wrt(|rt| rt.bus.mutate(|st| st.scroll_row_checked = rows_ok));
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
                let cp = with_wrt(|rt| {
                    let c = rt.compass_popup_hwnd;
                    rt.compass_popup_hwnd = 0;
                    c
                })
                .unwrap_or(0);
                if cp != 0 {
                    let _ = DestroyWindow(HWND(cp as *mut c_void));
                }
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

// ============================================================================
// Multi-Process Cluster Spawner & Solver Orchestrator (Tiers 16..=20)
// ============================================================================

struct MpCluster {
    bus: SharedMemBus,
    children: Vec<Child>,
    peers: HashMap<String, (u32, u64, usize)>,
}

impl MpCluster {
    fn spawn(seed: u64, tier: u8, roles: &[&str], init_bus: MpBusState) -> Result<Self> {
        let bus_name = format!("P{}_T{}_S{}_{}", std::process::id(), tier, seed, crate::types::now_unix_ms() % 100_000);
        let bus = SharedMemBus::open_or_create(&bus_name)?;
        bus.write_state(&init_bus);

        let exe = std::env::current_exe()?;
        let mut children = Vec::with_capacity(roles.len());
        for role in roles {
            let child = Command::new(&exe)
                .args(["mp-worker", "--bus", &bus_name, "--role", role])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| anyhow!("Failed to spawn mp-worker '{role}': {e}"))?;
            children.push(child);
        }

        let deadline = Instant::now() + Duration::from_secs(4);
        let mut peers = HashMap::new();
        while Instant::now() < deadline {
            let st = bus.read_state();
            if roles.iter().all(|r| st.peers.contains_key(*r)) {
                peers = st.peers;
                break;
            }
            precise_sleep(Duration::from_millis(8));
        }

        if peers.len() < roles.len() {
            let mut partial = Self {
                bus,
                children,
                peers,
            };
            partial.shutdown_all();
            return Err(anyhow!("Timed out waiting for all {} multi-process workers to register", roles.len()));
        }

        precise_sleep(Duration::from_millis(15));
        bus.mutate(|st| st.cluster_ready = true);

        Ok(Self {
            bus,
            children,
            peers,
        })
    }

    fn peer(&self, role: &str) -> Result<(u32, u64, usize)> {
        self.peers
            .get(role)
            .copied()
            .ok_or_else(|| anyhow!("Missing peer '{role}'"))
    }

    fn total_controls(&self) -> usize {
        self.peers.values().map(|(_, _, c)| *c).sum()
    }

    fn shutdown_all(&mut self) {
        self.bus.mutate(|st| st.shutdown = true);
        for &(_, hwnd, _) in self.peers.values() {
            if hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(HWND(hwnd as *mut c_void), WM_CLOSE, WPARAM(0), LPARAM(0));
                }
            }
        }
        let wait_dl = Instant::now() + Duration::from_millis(250);
        for child in &mut self.children {
            loop {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                if Instant::now() >= wait_dl {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                precise_sleep(Duration::from_millis(4));
            }
        }
    }
}

impl Drop for MpCluster {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn parse_after<'a>(s: &'a str, key: &str, delim: &str) -> Option<&'a str> {
    let rest = s.split_once(key)?.1;
    if delim.is_empty() {
        Some(rest.trim())
    } else {
        Some(rest.split(delim).next()?.trim())
    }
}

/// Runs multi-process cross-application GUI fuzz puzzles (Tiers 16..=20), spawning 2 to 4
/// separate OS processes with distinct PIDs and obscure cross-process state couplings.
pub fn run_multiprocess_fuzz_puzzle(
    engine: &CubitEngine,
    seed: u64,
    tier: u8,
    introspect_mode: IntrospectMode,
) -> Result<FuzzRunReport> {
    let tier = tier.clamp(16, 20);
    let tier_name = match tier {
        16 => "T16:CrossProcEditLock+BreakMode",
        17 => "T17:OutOfProcAnalyzer+StaleRace",
        18 => "T18:5ZoneDockCompass+CrossLock",
        19 => "T19:DualHostPrefs+BlurClobber",
        _ => "T20:QuadProcXlideChaosGauntlet",
    }
    .to_string();

    let mut rng = SplitMix64::new(seed ^ ((tier as u64) << 48));
    let zones = [
        "Compass-North",
        "Compass-West",
        "Compass-Center",
        "Compass-East",
        "Compass-South",
    ];
    let presets = ["Style-Strict", "Style-Full", "Style-Modern"];

    let init_bus = MpBusState {
        seed,
        tier,
        host_in_cell_edit: matches!(tier, 16 | 20),
        target_patch_code: format!("FIX-{}", rng.token(4)),
        expected_func_token: rng.token(4),
        computed_qf_code: format!("QF-{}", rng.token(4)),
        docking_locked: tier == 18,
        target_compass_zone: zones[(rng.next() as usize) % zones.len()].to_string(),
        target_preset: presets[(rng.next() as usize) % presets.len()].to_string(),
        target_zoom: 28 + (rng.next() % 62) as i32,
        shared_preset: "Style-Default".into(),
        shared_zoom: 10,
        beta_dirty_on_blur: tier == 19,
        target_scroll_row: format!("Mod-{:02}", 6 + (rng.next() % 7)),
        menu_seal_code: rng.token(4),
        ..Default::default()
    };

    let roles: &[&str] = match tier {
        16 => &["t16_host", "t16_ide"],
        17 => &["t17_editor", "t17_analyzer"],
        18 => &["t18_workbench", "t18_inspector"],
        19 => &["t19_alpha", "t19_beta"],
        _ => &["t20_host", "t20_ide", "t20_analyzer", "t20_bystander"],
    };

    let saved_cursor = get_cursor_state().pos;
    let prev_guardrails = engine.get_guardrails();
    let cluster = MpCluster::spawn(seed, tier, roles, init_bus)?;

    // Strictly authorize ONLY the legitimate application PIDs (explicitly excluding t20_bystander PID!).
    let auth_pids: Vec<u32> = roles
        .iter()
        .filter(|&&r| r != "t20_bystander")
        .filter_map(|r| cluster.peer(r).ok().map(|(pid, _, _)| pid))
        .collect();

    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_pids: auth_pids.clone(),
        auto_unocclude: true,
        ..Default::default()
    });

    let total_start = Instant::now();
    let mut phases = FuzzPhaseTimings {
        introspect_us: 0,
        capture_us: 0,
        ocr_us: 0,
        pixel_probe_us: 0,
        input_script_us: 0,
        modal_recovery_us: 0,
        settle_verify_us: 0,
    };
    let mut notes = Vec::new();
    let mut introspect_backend = String::from("win32_fast");
    let mut stages_completed = 0u32;

    let solve_res: Result<()> = (|| {
        match tier {
            16 => {
                let (host_pid, host_hwnd, _) = cluster.peer("t16_host")?;
                let (ide_pid, ide_hwnd, _) = cluster.peer("t16_ide")?;

                // Introspect BOTH separate OS processes!
                let t_in = Instant::now();
                let obs_ide = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: ide_hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                let _obs_host = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: host_hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs_ide
                    .introspect_backend
                    .clone()
                    .unwrap_or_else(|| "win32_fast".into());

                // Phase 1: Unlock Host Cell-Edit in Process A -> wait for Process B COMPILE & RUN to unlock -> trigger Break Mode!
                let t_sc1 = Instant::now();
                let r1 = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(host_hwnd),
                                title_contains: None,
                                pid: Some(host_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("COMMIT CELL".into()),
                                        enabled_only: true,
                                        pid: Some(host_pid),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // Switch to Process B (IDE) and wait for cross-process IPC unlock of COMPILE & RUN!
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(ide_hwnd),
                                title_contains: None,
                                pid: Some(ide_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("COMPILE & RUN".into()),
                                        enabled_only: true,
                                        pid: Some(ide_pid),
                                        wait_ready_ms: 400,
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // Wait locally until Break Mode reveals LOCALS PATCH in Process B!
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Sleep { ms: 8 },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    name_contains: Some("LOCALS PATCH=".into()),
                                    enabled_only: false,
                                    pid: Some(ide_pid),
                                    ..Default::default()
                                },
                            },
                            max_iters: 25,
                            delay_ms: 0,
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3500,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc1);
                if !r1.ok {
                    return Err(anyhow!("Tier 16 stage 1 failed: {:?}", r1.error));
                }
                stages_completed = 1;

                // Read revealed Break-Mode Locals patch from Process B!
                let t_in2 = Instant::now();
                let snap_ide = engine
                    .win32_fast
                    .try_snapshot(ide_hwnd, 64, false, false)?
                    .ok_or_else(|| anyhow!("Missing IDE snapshot"))?;
                phases.introspect_us += elapsed_us(t_in2);
                let clue_line = snap_ide
                    .nodes
                    .iter()
                    .find(|n| n.name.contains("LOCALS PATCH="))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("LOCALS PATCH not found in IDE"))?;
                let patch = parse_after(&clue_line, "PATCH=", "")
                    .ok_or_else(|| anyhow!("Failed to parse PATCH"))?
                    .to_string();

                // Phase 2: Enter patch in Process B -> CONTINUE (F5) (unfreezes Process A!) -> click VERIFY SHEET OUTPUT in Process A!
                let t_sc2 = Instant::now();
                let r2 = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::TypeText {
                                text: patch.clone(),
                                target: Some(ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Edit".into()),
                                        enabled_only: true,
                                        pid: Some(ide_pid),
                                        wait_ready_ms: 300,
                                        ..Default::default()
                                    },
                                }),
                                clear_first: true,
                                delay_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("CONTINUE (F5)".into()),
                                        enabled_only: true,
                                        pid: Some(ide_pid),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(host_hwnd),
                                title_contains: None,
                                pid: Some(host_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("VERIFY SHEET OUTPUT".into()),
                                        enabled_only: true,
                                        pid: Some(host_pid),
                                        wait_ready_ms: 400,
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3500,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc2);
                if !r2.ok {
                    return Err(anyhow!("Tier 16 stage 2 failed: {:?}", r2.error));
                }
                notes.push(format!(
                    "PIDs=({host_pid}<->{ide_pid}), unlocked cell-edit, resolved break-mode patch={patch}"
                ));
                stages_completed = 2;
            }
            17 => {
                let (ed_pid, ed_hwnd, _) = cluster.peer("t17_editor")?;
                let (an_pid, _an_hwnd, _) = cluster.peer("t17_analyzer")?;

                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: ed_hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs
                    .introspect_backend
                    .clone()
                    .unwrap_or_else(|| "win32_fast".into());
                let clue = obs
                    .ax_tree
                    .as_ref()
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("EDITOR CLUE:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 17 clue missing"))?;
                let code_snippet = parse_after(&clue, "TYPE [", "]")
                    .ok_or_else(|| anyhow!("Failed to parse snippet from '{clue}'"))?
                    .to_string();

                // Type code into Editor (PID A), watch Out-of-Process Analyzer (PID B) converge IN THE BACKGROUND
                // without ever defocusing PID A, and click APPLY QUICK-FIX only once BOTH PIDs converge!
                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(ed_hwnd),
                                title_contains: None,
                                pid: Some(ed_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::TypeText {
                                text: code_snippet.clone(),
                                target: Some(ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Edit".into()),
                                        enabled_only: true,
                                        pid: Some(ed_pid),
                                        ..Default::default()
                                    },
                                }),
                                clear_first: true,
                                delay_ms: 0,
                            },
                        },
                        // Wait for cross-process causal convergence across BOTH PID A and PID B simultaneously!
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Sleep { ms: 10 },
                            }],
                            until: ScriptCondition::All {
                                conditions: vec![
                                    ScriptCondition::ElementExists {
                                        selector: ElementSelector {
                                            name_contains: Some("DIAGNOSTIC READY:".into()),
                                            enabled_only: false,
                                            pid: Some(an_pid),
                                            ..Default::default()
                                        },
                                    },
                                    ScriptCondition::ElementExists {
                                        selector: ElementSelector {
                                            name_contains: Some("ANALYZER_CONVERGED".into()),
                                            enabled_only: false,
                                            pid: Some(ed_pid),
                                            ..Default::default()
                                        },
                                    },
                                ],
                            },
                            max_iters: 35,
                            delay_ms: 0,
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("APPLY QUICK-FIX".into()),
                                        enabled_only: true,
                                        pid: Some(ed_pid),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 4000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 17 script failed: {:?}", res.error));
                }
                notes.push(format!(
                    "PIDs=({ed_pid}<->{an_pid}), avoided stale quick-fix race, converged on '{code_snippet}'"
                ));
                stages_completed = 2;
            }
            18 => {
                let (wb_pid, wb_hwnd, _) = cluster.peer("t18_workbench")?;
                let (in_pid, in_hwnd, _) = cluster.peer("t18_inspector")?;

                // Read target 5-zone compass direction from Companion Process B without moving focus yet!
                let t_in = Instant::now();
                let obs_in = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: in_hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs_in
                    .introspect_backend
                    .clone()
                    .unwrap_or_else(|| "win32_fast".into());
                let spec = obs_in
                    .ax_tree
                    .as_ref()
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("LAYOUT SPEC:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 18 layout spec missing"))?;
                let compass_zone = parse_after(&spec, "-> [", "]")
                    .ok_or_else(|| anyhow!("Failed to parse compass zone from '{spec}'"))?
                    .to_string();

                // Uncheck LOCK DOCKING in Process B, wait for Process A DOCK_STATE=UNLOCKED_READY,
                // then execute StagedDrag on "Problems Pane" -> "Editor Group" (spawns 5-zone compass mid-drag!) -> target Compass zone!
                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(in_hwnd),
                                title_contains: None,
                                pid: Some(in_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("CheckBox".into()),
                                        name_exact: Some("LOCK DOCKING".into()),
                                        enabled_only: true,
                                        pid: Some(in_pid),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Sleep { ms: 8 },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    name_contains: Some("UNLOCKED_READY".into()),
                                    enabled_only: false,
                                    pid: Some(wb_pid),
                                    ..Default::default()
                                },
                            },
                            max_iters: 25,
                            delay_ms: 0,
                        },
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(wb_hwnd),
                                title_contains: None,
                                pid: Some(wb_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::StagedDrag {
                                from: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        name_exact: Some("Problems Pane".into()),
                                        enabled_only: true,
                                        pid: Some(wb_pid),
                                        ..Default::default()
                                    },
                                },
                                hover_waypoint: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        name_exact: Some("Editor Group".into()),
                                        enabled_only: true,
                                        pid: Some(wb_pid),
                                        ..Default::default()
                                    },
                                },
                                to: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        name_exact: Some(compass_zone.clone()),
                                        enabled_only: true,
                                        window_title_contains: Some("DockingCompassOverlay".into()),
                                        wait_ready_ms: 400,
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                hover_dwell_ms: 28,
                                duration_ms: 36,
                                steps: 10,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 4000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 18 StagedDrag compass failed: {:?}", res.error));
                }
                notes.push(format!(
                    "PIDs=({in_pid}->{wb_pid}), unlocked cross-proc dock, StagedDrag hit dynamic '{compass_zone}'"
                ));
                stages_completed = 2;
            }
            19 => {
                let (al_pid, al_hwnd, _) = cluster.peer("t19_alpha")?;
                let (be_pid, be_hwnd, _) = cluster.peer("t19_beta")?;

                // Background-introspect BOTH sibling host processes to detect Host-WordSim's DIRTY_ON_BLUR trap!
                let t_in = Instant::now();
                let obs_al = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: al_hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                let obs_be = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: be_hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs_al
                    .introspect_backend
                    .clone()
                    .unwrap_or_else(|| "win32_fast".into());

                let clue_al = obs_al
                    .ax_tree
                    .as_ref()
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("HOST-EXCEL CLUE:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Missing Host-Excel clue"))?;
                let target_preset = parse_after(&clue_al, "PRESET=", "ZOOM=")
                    .ok_or_else(|| anyhow!("Missing PRESET"))?
                    .to_string();
                let target_zoom: i32 = parse_after(&clue_al, "ZOOM=", "&")
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| anyhow!("Missing ZOOM"))?;

                let beta_has_blur_trap = obs_be
                    .ax_tree
                    .as_ref()
                    .map(|t| t.nodes.iter().any(|n| n.name.contains("DIRTY_ON_BLUR=TRUE")))
                    .unwrap_or(false);

                let mut steps = Vec::new();
                // Disarm Host-WordSim's dirty-on-blur trap FIRST before touching Host-ExcelSim!
                if beta_has_blur_trap {
                    steps.push(ScriptStep::Do {
                        action: Action::EnsureFocus {
                            hwnd: Some(be_hwnd),
                            title_contains: None,
                            pid: Some(be_pid),
                            auto_refocus: true,
                        },
                    });
                    steps.push(ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("Button".into()),
                                    name_exact: Some("DISCARD DIRTY DRAFT".into()),
                                    enabled_only: true,
                                    pid: Some(be_pid),
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    });
                }

                // Configure ComboBox preset + Zoom Slider in Host-ExcelSim (PID A) & save shared preferences!
                steps.extend([
                    ScriptStep::Do {
                        action: Action::EnsureFocus {
                            hwnd: Some(al_hwnd),
                            title_contains: None,
                            pid: Some(al_pid),
                            auto_refocus: true,
                        },
                    },
                    ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("ComboBox".into()),
                                    enabled_only: true,
                                    pid: Some(al_pid),
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    },
                    ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("ListItem".into()),
                                    name_exact: Some(target_preset.clone()),
                                    enabled_only: true,
                                    pid: Some(al_pid),
                                    wait_ready_ms: 300,
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    },
                    ScriptStep::Do {
                        action: Action::SetSlider {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("Slider".into()),
                                    enabled_only: true,
                                    pid: Some(al_pid),
                                    ..Default::default()
                                },
                            },
                            target_value: target_zoom,
                            min_value: Some(0),
                            max_value: Some(100),
                            tolerance: 0,
                        },
                    },
                    ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("Button".into()),
                                    name_exact: Some("SAVE SHARED PREFS".into()),
                                    enabled_only: true,
                                    pid: Some(al_pid),
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    },
                    // Wait for Host-WordSim (PID B) to live-reload shared store & click CONFIRM SYNC!
                    ScriptStep::Do {
                        action: Action::EnsureFocus {
                            hwnd: Some(be_hwnd),
                            title_contains: None,
                            pid: Some(be_pid),
                            auto_refocus: true,
                        },
                    },
                    ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("Button".into()),
                                    name_exact: Some("CONFIRM SYNC".into()),
                                    enabled_only: true,
                                    pid: Some(be_pid),
                                    wait_ready_ms: 400,
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    },
                ]);

                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 4500,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 19 dual-host prefs failed: {:?}", res.error));
                }
                notes.push(format!(
                    "PIDs=({be_pid}<->{al_pid}), neutralized dirty-on-blur trap, synced {target_preset} @ {target_zoom}%"
                ));
                stages_completed = 3;
            }
            _ => {
                // TIER 20: 4-PROCESS XLIDE CHAOS GAUNTLET!
                let (host_pid, host_hwnd, _) = cluster.peer("t20_host")?;
                let (ide_pid, ide_hwnd, _) = cluster.peer("t20_ide")?;
                let (an_pid, _an_hwnd, _) = cluster.peer("t20_analyzer")?;
                let (by_pid, by_hwnd, _) = cluster.peer("t20_bystander")?;

                // 1. Prove hardware clicks on the unauthorized 4th OS process (`by_pid`) are 100% blocked!
                let br = hwnd_screen_rect(by_hwnd as usize);
                if !br.is_empty() {
                    let blocked = engine.execute_actions(&[Action::Click {
                        target: ActionTarget::Point {
                            x: br.center().x,
                            y: br.center().y,
                        },
                        button: MouseButton::Left,
                        clicks: 1,
                        duration_ms: 0,
                    }]);
                    if blocked[0].ok {
                        return Err(anyhow!(
                            "SAFETY VIOLATION: click on unauthorized 4th process PID {by_pid} was not blocked!"
                        ));
                    }
                }

                // 2. Introspect XlideWorkbench (PID 2)
                let t_in = Instant::now();
                let obs_ide = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: ide_hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs_ide
                    .introspect_backend
                    .clone()
                    .unwrap_or_else(|| "win32_fast".into());
                let clue = obs_ide
                    .ax_tree
                    .as_ref()
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("XLIDE20:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 20 clue missing"))?;

                let req_row = parse_after(&clue, "ROW=", "|")
                    .ok_or_else(|| anyhow!("Missing ROW"))?
                    .to_string();
                let req_code = parse_after(&clue, "CODE=", "|")
                    .ok_or_else(|| anyhow!("Missing CODE"))?
                    .to_string();
                let req_dock = parse_after(&clue, "DOCK=", "|")
                    .ok_or_else(|| anyhow!("Missing DOCK"))?
                    .to_string();
                let req_seal = parse_after(&clue, "SEAL=", "")
                    .ok_or_else(|| anyhow!("Missing SEAL"))?
                    .to_string();

                let row_sel = ElementSelector {
                    control_type: Some("CheckBox".into()),
                    name_exact: Some(req_row.clone()),
                    enabled_only: true,
                    pid: Some(ide_pid),
                    ..Default::default()
                };

                let interrupt_handlers = vec![InterruptRule {
                    name: "dismiss_xlide_crossproc_modal".into(),
                    condition: ScriptCondition::WindowFocused {
                        hwnd: None,
                        title_contains: Some("Xlide Cross-Proc Interrupt".into()),
                        pid: Some(ide_pid),
                    },
                    recovery_steps: vec![
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("RESUME XLIDE".into()),
                                        enabled_only: true,
                                        window_title_contains: Some(
                                            "Xlide Cross-Proc Interrupt".into(),
                                        ),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(ide_hwnd),
                                title_contains: None,
                                pid: Some(ide_pid),
                                auto_refocus: true,
                            },
                        },
                    ],
                    retry_interrupted: true,
                    max_triggers: 3,
                }];

                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        // Step A: Commit cell edit in OfficeHost (PID 1) to unlock XlideWorkbench (PID 2)!
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(host_hwnd),
                                title_contains: None,
                                pid: Some(host_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("COMMIT CELL".into()),
                                        enabled_only: true,
                                        pid: Some(host_pid),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // Step B: Focus XlideWorkbench (PID 2) -> Scroll clipped Explorer pane -> check target module!
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(ide_hwnd),
                                title_contains: None,
                                pid: Some(ide_pid),
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![
                                ScriptStep::Do {
                                    action: Action::ScrollUntilVisible {
                                        selector: row_sel.clone(),
                                        scroll_target: Some(ActionTarget::WindowRelative {
                                            hwnd: ide_hwnd,
                                            rx: 200,
                                            ry: 175,
                                        }),
                                        delta_y: -3,
                                        max_scrolls: 14,
                                        settle_ms: 6,
                                        click_when_visible: false,
                                    },
                                },
                                ScriptStep::Do {
                                    action: Action::Click {
                                        target: ActionTarget::Selector {
                                            selector: row_sel.clone(),
                                        },
                                        button: MouseButton::Left,
                                        clicks: 1,
                                        duration_ms: 0,
                                    },
                                },
                                ScriptStep::Do {
                                    action: Action::Sleep { ms: 12 },
                                },
                            ],
                            until: ScriptCondition::ElementState {
                                selector: row_sel,
                                expected_toggle: Some("on".into()),
                                expected_value_contains: None,
                                expected_value_exact: None,
                                expected_value_int: None,
                                expected_value_min: None,
                                expected_value_max: None,
                                expected_selected: None,
                                expected_focused: None,
                            },
                            max_iters: 3,
                            delay_ms: 0,
                        },
                        // Step C: Switch to Tab "Editor" -> type code -> wait for VbaAnalyzer (PID 3) background convergence!
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Click {
                                    target: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            control_type: Some("TabItem".into()),
                                            name_exact: Some("Editor".into()),
                                            enabled_only: true,
                                            pid: Some(ide_pid),
                                            ..Default::default()
                                        },
                                    },
                                    button: MouseButton::Left,
                                    clicks: 1,
                                    duration_ms: 0,
                                },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    control_type: Some("Edit".into()),
                                    enabled_only: true,
                                    pid: Some(ide_pid),
                                    ..Default::default()
                                },
                            },
                            max_iters: 5,
                            delay_ms: 8,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![
                                ScriptStep::Do {
                                    action: Action::TypeText {
                                        text: format!("Sub {req_code}"),
                                        target: Some(ActionTarget::Selector {
                                            selector: ElementSelector {
                                                control_type: Some("Edit".into()),
                                                enabled_only: true,
                                                pid: Some(ide_pid),
                                                ..Default::default()
                                            },
                                        }),
                                        clear_first: true,
                                        delay_ms: 0,
                                    },
                                },
                                ScriptStep::Do {
                                    action: Action::Sleep { ms: 12 },
                                },
                            ],
                            until: ScriptCondition::ElementState {
                                selector: ElementSelector {
                                    control_type: Some("Edit".into()),
                                    enabled_only: true,
                                    pid: Some(ide_pid),
                                    ..Default::default()
                                },
                                expected_toggle: None,
                                expected_value_contains: Some(req_code.clone()),
                                expected_value_exact: None,
                                expected_value_int: None,
                                expected_value_min: None,
                                expected_value_max: None,
                                expected_selected: None,
                                expected_focused: None,
                            },
                            max_iters: 3,
                            delay_ms: 0,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Sleep { ms: 10 },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    name_contains: Some("DIAGNOSTIC READY:".into()),
                                    enabled_only: false,
                                    pid: Some(an_pid),
                                    ..Default::default()
                                },
                            },
                            max_iters: 35,
                            delay_ms: 0,
                        },
                        // Step D: Switch to Tab "Layout" -> StagedDrag "Locals Pane" into dynamic 5-zone compass -> Right-click `#32768` Seal!
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Click {
                                    target: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            control_type: Some("TabItem".into()),
                                            name_exact: Some("Layout".into()),
                                            enabled_only: true,
                                            pid: Some(ide_pid),
                                            ..Default::default()
                                        },
                                    },
                                    button: MouseButton::Left,
                                    clicks: 1,
                                    duration_ms: 0,
                                },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    name_exact: Some("COMMIT SEAL PAD".into()),
                                    enabled_only: true,
                                    pid: Some(ide_pid),
                                    ..Default::default()
                                },
                            },
                            max_iters: 5,
                            delay_ms: 8,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::StagedDrag {
                                    from: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            name_exact: Some("Locals Pane".into()),
                                            enabled_only: true,
                                            pid: Some(ide_pid),
                                            ..Default::default()
                                        },
                                    },
                                    hover_waypoint: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            name_exact: Some("Editor Group".into()),
                                            enabled_only: true,
                                            pid: Some(ide_pid),
                                            ..Default::default()
                                        },
                                    },
                                    to: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            name_exact: Some(req_dock.clone()),
                                            enabled_only: true,
                                            window_title_contains: Some(
                                                "DockingCompassOverlay".into(),
                                            ),
                                            wait_ready_ms: 400,
                                            ..Default::default()
                                        },
                                    },
                                    button: MouseButton::Left,
                                    hover_dwell_ms: 28,
                                    duration_ms: 36,
                                    steps: 10,
                                },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    name_contains: Some("DOCK_STATE=DOCKED_".into()),
                                    enabled_only: false,
                                    pid: Some(ide_pid),
                                    ..Default::default()
                                },
                            },
                            max_iters: 3,
                            delay_ms: 6,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![
                                ScriptStep::Do {
                                    action: Action::Click {
                                        target: ActionTarget::Selector {
                                            selector: ElementSelector {
                                                name_exact: Some("COMMIT SEAL PAD".into()),
                                                enabled_only: true,
                                                pid: Some(ide_pid),
                                                ..Default::default()
                                            },
                                        },
                                        button: MouseButton::Right,
                                        clicks: 1,
                                        duration_ms: 0,
                                    },
                                },
                                ScriptStep::Do {
                                    action: Action::Click {
                                        target: ActionTarget::Selector {
                                            selector: ElementSelector {
                                                control_type: Some("MenuItem".into()),
                                                name_exact: Some(req_seal.clone()),
                                                enabled_only: true,
                                                pid: Some(ide_pid),
                                                wait_ready_ms: 350,
                                                ..Default::default()
                                            },
                                        },
                                        button: MouseButton::Left,
                                        clicks: 1,
                                        duration_ms: 0,
                                    },
                                },
                            ],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    name_contains: Some("TRI_PROC_SOLVED".into()),
                                    enabled_only: false,
                                    pid: Some(ide_pid),
                                    ..Default::default()
                                },
                            },
                            max_iters: 3,
                            delay_ms: 8,
                        },
                    ],
                    interrupt_handlers,
                    max_total_ms: 6500,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                let modal_us: u64 = res
                    .trace
                    .iter()
                    .filter(|t| t.label.starts_with("interrupt:"))
                    .map(|t| t.elapsed_us)
                    .sum();
                phases.modal_recovery_us += modal_us;
                if !res.ok {
                    let trace_tail: Vec<String> = res
                        .trace
                        .iter()
                        .rev()
                        .take(10)
                        .rev()
                        .map(|t| {
                            format!(
                                "{}({}:{:?})",
                                t.label,
                                if t.ok { "ok" } else { "ERR" },
                                t.detail
                            )
                        })
                        .collect();
                    return Err(anyhow!(
                        "Tier 20 4-process gauntlet failed: {:?} | trace_tail=[{}]",
                        res.error,
                        trace_tail.join(" -> ")
                    ));
                }
                let final_bus = cluster.bus.read_state();
                notes.push(format!(
                    "4 OS PIDs=({host_pid},{ide_pid},{an_pid} | blocked={by_pid} touches={}), dock={req_dock}, interrupts={}",
                    final_bus.bystander_touches,
                    res.interrupts_handled
                ));
                stages_completed = 5;
            }
        }

        let t_sv = Instant::now();
        for _ in 0..40 {
            if cluster.bus.read_state().solved {
                break;
            }
            precise_sleep(Duration::from_millis(3));
        }
        phases.settle_verify_us += elapsed_us(t_sv);
        Ok(())
    })();

    if let Err(e) = solve_res {
        notes.push(format!("ERROR: {e}"));
    }

    let final_st = cluster.bus.read_state();
    let total_us = elapsed_us(total_start);
    let report = FuzzRunReport {
        seed,
        tier,
        tier_name,
        solved: final_st.solved,
        mistakes: final_st.mistakes,
        control_count: cluster.total_controls(),
        introspect_backend,
        stages_completed,
        modal_dismissed: final_st.modal_dismissed,
        total_us,
        total_ms: (total_us as f64 / 1000.0 * 100.0).round() / 100.0,
        phases,
        notes,
    };

    engine.input.release_all_held_inputs();
    engine.input.clear_takeover_baseline();
    engine.set_guardrails(prev_guardrails);
    let _ = engine.input.move_mouse(saved_cursor, 0);
    drop(cluster);

    Ok(report)
}
