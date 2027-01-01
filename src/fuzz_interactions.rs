use crate::dpi::{init_dpi_awareness, precise_sleep};
use crate::engine::CubitEngine;
use crate::fuzz_sandbox::{FuzzPhaseTimings, FuzzRunReport};
use crate::introspect::windows::get_cursor_state;
use crate::script::{InterruptRule, ScriptCondition, ScriptRequest, ScriptStep};
use crate::types::{
    Action, ActionTarget, AxFormat, ElementSelector, GuardrailsConfig, IntrospectMode,
    MouseButton, ObserveOptions, ObserveTarget, Point, Rect, WaitCondition, elapsed_us,
};
use anyhow::{Result, anyhow};
use crossbeam_channel::bounded;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, Once};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{BOOL, COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_TRANSITIONS_FORCEDISABLED, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, COLOR_WINDOW, ClientToScreen, CreateSolidBrush, DeleteObject, EndPaint, FillRect,
    GetSysColorBrush, InvalidateRect, PAINTSTRUCT, ScreenToClient, UpdateWindow,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, ReleaseCapture, SetCapture};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BM_GETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW,
    CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, ES_AUTOHSCROLL, GetClientRect, GetCursorPos, GetMessageW, GetParent,
    GetWindowRect, GetWindowTextW, HMENU, MSG, MoveWindow, PostMessageW, PostQuitMessage,
    RegisterClassW, SW_HIDE, SW_SHOW, SW_SHOWNOACTIVATE, SendMessageW, SetForegroundWindow,
    SetTimer, SetWindowTextW, ShowWindow, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    TPM_TOPALIGN, TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE,
    WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NOTIFY, WM_PAINT, WM_TIMER, WM_USER, WNDCLASSW, WS_BORDER, WS_CHILD,
    WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_DISABLED, WS_EX_TOPMOST, WS_OVERLAPPEDWINDOW, WS_POPUP,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::{PCWSTR, s, w};

const WM_IX_CLOSE: u32 = WM_USER + 210;
const WM_IX_SPAWN_STAGE2: u32 = WM_USER + 211;
const WM_IX_SPAWN_STAGE3: u32 = WM_USER + 212;
const WM_IX_SPAWN_MODAL: u32 = WM_USER + 213;

const TIMER_IX_KILL: usize = 999;
const TIMER_IX_SCROLL_DRIFT: usize = 201;
const TIMER_IX_HOVER_CHECK: usize = 202;
const TIMER_IX_BAY_OSC: usize = 203;
const TIMER_IX_SPLASH_DIE: usize = 204;
const TIMER_IX_RESPAWN_GAP: usize = 205;
const TIMER_IX_STAGE3_GAP: usize = 206;
const TIMER_IX_ASYNC_MODAL: usize = 207;

const CBS_DROPDOWNLIST_STYLE: u32 = 0x0003;
const CB_ADDSTRING_MSG: u32 = 0x0143;
const CB_GETCURSEL_MSG: u32 = 0x0147;
const CB_SETCURSEL_MSG: u32 = 0x014E;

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

static INIT_COMCTL: Once = Once::new();

fn ensure_common_controls() {
    INIT_COMCTL.call_once(|| unsafe {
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
    fn code(&mut self, len: usize) -> String {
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

struct ScrollChildEntry {
    hwnd: usize,
    x: i32,
    base_y: i32,
    w: i32,
    h: i32,
}

struct IxSharedState {
    seed: u64,
    tier: u8,
    active_main_hwnd: Arc<AtomicU64>,
    bystander_hwnd: usize,
    modal_hwnd: usize,
    modal_dismissed: Arc<AtomicBool>,
    bystander_touches: Arc<AtomicU32>,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    control_count: usize,

    // Common labels
    clue_hwnd: usize,
    status_hwnd: usize,

    // Tier 11 & 15 scroll pane state
    scroll_pane_hwnd: usize,
    scroll_y: i32,
    max_scroll_y: i32,
    scroll_drift_dir: i32,
    scroll_children: Vec<ScrollChildEntry>,
    scroll_rows: Vec<(usize, String)>,
    required_rows: Vec<String>,

    // Tier 12 & 15 hover + drag-drop + slider state
    sensor_hwnd: usize,
    hover_started_at: Option<Instant>,
    hover_ticks: u32,
    hover_unlocked: bool,
    token_hwnd: usize,
    dragging_token: bool,
    drag_grab_dx: i32,
    drag_grab_dy: i32,
    hazard_hwnd: usize,
    drop_bay_hwnd: usize,
    bay_base_x: i32,
    bay_y: i32,
    bay_phase: i32,
    payload_docked: bool,
    slider_hwnd: usize,
    target_slider_val: i32,
    engage_hwnd: usize,

    // Tier 13 & 15 tabs + combo + context menu state
    tab_hwnd: usize,
    tab_pages: [Vec<usize>; 3],
    ack_chk_hwnd: usize,
    combo_hwnd: usize,
    protocols: Vec<String>,
    target_proto_idx: usize,
    context_pad_hwnd: usize,
    menu_auth_code: String,

    // Tier 14 multi-window handoff & crash-respawn state
    lifecycle_stage: u8,
    stage1_gate_name: String,
    stage1_gates: Vec<(usize, String)>,
    stage1_passed: bool,
    recovery_edit_hwnd: usize,
    secret_pin: String,
}

static IX_STATE: Mutex<Option<HashMap<usize, Arc<Mutex<IxSharedState>>>>> = Mutex::new(None);

fn bind_hwnd_state(hwnd_raw: usize, st: &Arc<Mutex<IxSharedState>>) {
    if hwnd_raw == 0 {
        return;
    }
    IX_STATE
        .lock()
        .get_or_insert_with(HashMap::new)
        .insert(hwnd_raw, Arc::clone(st));
}

fn unbind_hwnd_state(hwnd_raw: usize) {
    if let Some(m) = IX_STATE.lock().as_mut() {
        m.remove(&hwnd_raw);
    }
}

fn get_state_arc(hwnd_raw: usize) -> Option<Arc<Mutex<IxSharedState>>> {
    let map = IX_STATE.lock();
    if let Some(m) = map.as_ref() {
        if let Some(st) = m.get(&hwnd_raw) {
            return Some(Arc::clone(st));
        }
    }
    drop(map);
    if let Ok(parent) = unsafe { GetParent(HWND(hwnd_raw as *mut c_void)) } {
        if !parent.0.is_null() {
            return IX_STATE
                .lock()
                .as_ref()
                .and_then(|m| m.get(&(parent.0 as usize)).cloned());
        }
    }
    None
}

fn with_ix<F, R>(hwnd_raw: usize, f: F) -> Option<R>
where
    F: FnOnce(&mut IxSharedState) -> R,
{
    let arc = get_state_arc(hwnd_raw)?;
    let mut guard = arc.lock();
    Some(f(&mut guard))
}

struct IxSandboxHandle {
    initial_hwnd: u64,
    active_main_hwnd: Arc<AtomicU64>,
    bystander_hwnd: u64,
    control_count: usize,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    modal_dismissed: Arc<AtomicBool>,
    bystander_touches: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    controller_hwnd: u64,
    join: Option<thread::JoinHandle<()>>,
}

impl IxSandboxHandle {
    fn spawn(seed: u64, tier: u8) -> Result<Self> {
        init_dpi_awareness();
        ensure_common_controls();

        let active_main_hwnd = Arc::new(AtomicU64::new(0));
        let solved = Arc::new(AtomicBool::new(false));
        let mistakes = Arc::new(AtomicU32::new(0));
        let modal_dismissed = Arc::new(AtomicBool::new(false));
        let bystander_touches = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let (tx, rx) = bounded::<Result<(u64, u64, u64, usize)>>(1);
        let am = Arc::clone(&active_main_hwnd);
        let sv = Arc::clone(&solved);
        let ms = Arc::clone(&mistakes);
        let md = Arc::clone(&modal_dismissed);
        let bt = Arc::clone(&bystander_touches);
        let cl = Arc::clone(&closed);

        let join = thread::Builder::new()
            .name(format!("cubit-ix-t{tier}-s{seed}"))
            .spawn(move || ix_thread_main(seed, tier, am, sv, ms, md, bt, cl, tx))?;

        let (controller_hwnd, initial_hwnd, bystander_hwnd, control_count) = rx
            .recv_timeout(Duration::from_secs(4))
            .map_err(|_| anyhow!("Timed out spawning interaction sandbox T{tier}"))??;

        Ok(Self {
            initial_hwnd,
            active_main_hwnd,
            bystander_hwnd,
            control_count,
            solved,
            mistakes,
            modal_dismissed,
            bystander_touches,
            closed,
            controller_hwnd,
            join: Some(join),
        })
    }

    fn close(mut self) {
        self.close_inner();
    }

    fn close_inner(&mut self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = PostMessageW(
                    HWND(self.controller_hwnd as *mut c_void),
                    WM_IX_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for IxSandboxHandle {
    fn drop(&mut self) {
        self.close_inner();
    }
}

fn disable_dwm_transitions(hwnd: HWND) {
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

fn create_child(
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

fn register_ix_classes(hinst: windows::Win32::Foundation::HMODULE) {
    unsafe {
        let classes: &[(PCWSTR, unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT)] = &[
            (w!("CubitIxControllerClass"), ix_controller_proc),
            (w!("CubitIxMainClass"), ix_main_proc),
            (w!("CubitIxScrollPaneClass"), ix_scroll_pane_proc),
            (w!("CubitIxSensorClass"), ix_sensor_proc),
            (w!("CubitIxDragTokenClass"), ix_drag_token_proc),
            (w!("CubitIxZoneClass"), ix_zone_proc),
            (w!("CubitIxContextPadClass"), ix_context_pad_proc),
            (w!("CubitIxAuxClass"), ix_aux_proc),
        ];
        for (name, proc_fn) in classes {
            let _ = RegisterClassW(&WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(*proc_fn),
                hInstance: hinst.into(),
                hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                lpszClassName: *name,
                ..Default::default()
            });
        }
    }
}

fn ix_thread_main(
    seed: u64,
    tier: u8,
    active_main_hwnd: Arc<AtomicU64>,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    modal_dismissed: Arc<AtomicBool>,
    bystander_touches: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    ready_tx: crossbeam_channel::Sender<Result<(u64, u64, u64, usize)>>,
) {
    unsafe {
        let Ok(hinst) = GetModuleHandleW(None) else {
            let _ = ready_tx.send(Err(anyhow!("GetModuleHandleW failed")));
            return;
        };
        register_ix_classes(hinst);

        // Hidden thread-lifetime controller window so Tier 14 can destroy & recreate top-level
        // application HWNDs across zero-window gaps without prematurely exiting the message loop!
        let Ok(ctrl_hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("CubitIxControllerClass"),
            w!("CubitIxController"),
            WS_POPUP,
            0,
            0,
            1,
            1,
            None,
            None,
            hinst,
            None,
        ) else {
            let _ = ready_tx.send(Err(anyhow!("Controller CreateWindowExW failed")));
            return;
        };
        let ctrl_raw = ctrl_hwnd.0 as usize;
        let _ = SetTimer(ctrl_hwnd, TIMER_IX_KILL, 5000, None);

        let mut rng = SplitMix64::new(seed ^ ((tier as u64) << 40));
        let start_x = 80 + (rng.next() % 70) as i32;
        let start_y = 70 + (rng.next() % 50) as i32;

        let protocols: Vec<String> = [
            "Proto-Alpha",
            "Proto-Bravo",
            "Proto-Charlie",
            "Proto-Delta",
            "Proto-Echo",
            "Proto-Foxtrot",
            "Proto-Golf",
            "Proto-Hotel",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let target_proto_idx = 2 + ((rng.next() as usize) % (protocols.len() - 2));
        let target_slider_val = 22 + (rng.next() % 66) as i32;
        let menu_auth_code = rng.code(4);
        let secret_pin = rng.code(5);

        let r1 = 6 + (rng.next() % 5) as usize;
        let r2 = 12 + (rng.next() % 5) as usize;
        let required_rows = vec![format!("Row-{r1:02}"), format!("Row-{r2:02}")];
        let stage1_choices = ["Relay-North", "Relay-East", "Relay-West"];
        let stage1_gate_name = stage1_choices[(rng.next() as usize) % stage1_choices.len()].to_string();

        let state = Arc::new(Mutex::new(IxSharedState {
            seed,
            tier,
            active_main_hwnd: Arc::clone(&active_main_hwnd),
            bystander_hwnd: 0,
            modal_hwnd: 0,
            modal_dismissed,
            bystander_touches,
            solved,
            mistakes,
            control_count: 0,
            clue_hwnd: 0,
            status_hwnd: 0,
            scroll_pane_hwnd: 0,
            scroll_y: 0,
            max_scroll_y: 0,
            scroll_drift_dir: 1,
            scroll_children: Vec::new(),
            scroll_rows: Vec::new(),
            required_rows,
            sensor_hwnd: 0,
            hover_started_at: None,
            hover_ticks: 0,
            hover_unlocked: false,
            token_hwnd: 0,
            dragging_token: false,
            drag_grab_dx: 0,
            drag_grab_dy: 0,
            hazard_hwnd: 0,
            drop_bay_hwnd: 0,
            bay_base_x: 380,
            bay_y: 182,
            bay_phase: 0,
            payload_docked: false,
            slider_hwnd: 0,
            target_slider_val,
            engage_hwnd: 0,
            tab_hwnd: 0,
            tab_pages: [Vec::new(), Vec::new(), Vec::new()],
            ack_chk_hwnd: 0,
            combo_hwnd: 0,
            protocols,
            target_proto_idx,
            context_pad_hwnd: 0,
            menu_auth_code,
            lifecycle_stage: 1,
            stage1_gate_name,
            stage1_gates: Vec::new(),
            stage1_passed: false,
            recovery_edit_hwnd: 0,
            secret_pin,
        }));
        bind_hwnd_state(ctrl_raw, &state);

        let initial_hwnd = match tier {
            11 => build_tier11_window(hinst, start_x, start_y, &state),
            12 => build_tier12_window(hinst, start_x, start_y, &state),
            13 => build_tier13_window(hinst, start_x, start_y, &state),
            14 => build_tier14_splash(hinst, ctrl_hwnd, start_x, start_y, &state),
            _ => build_tier15_window(hinst, start_x, start_y, &state),
        };

        if initial_hwnd == 0 {
            let _ = ready_tx.send(Err(anyhow!("Failed to build window for Tier {tier}")));
            return;
        }
        active_main_hwnd.store(initial_hwnd as u64, Ordering::Release);

        let (bystander, ctrl_count) = {
            let g = state.lock();
            (g.bystander_hwnd as u64, g.control_count)
        };
        let _ = ready_tx.send(Ok((
            ctrl_raw as u64,
            initial_hwnd as u64,
            bystander,
            ctrl_count,
        )));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        closed.store(true, Ordering::Release);
        unbind_hwnd_state(ctrl_raw);
    }
}

unsafe fn build_tier11_window(
    hinst: windows::Win32::Foundation::HMODULE,
    x: i32,
    y: i32,
    state: &Arc<Mutex<IxSharedState>>,
) -> usize {
    let (seed, req_str) = {
        let g = state.lock();
        (g.seed, g.required_rows.join(","))
    };
    let title = wide(&format!("Cubit Interaction Sandbox T11 Seed={seed}"));
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxMainClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            x,
            y,
            680,
            430,
            None,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = hwnd.0 as usize;
    bind_hwnd_state(raw, state);

    let clue = format!("CLUE: SCROLL & CHECK [{req_str}] THEN [SCROLL-COMMIT]");
    let clue_h = create_child(hwnd, hinst, w!("STATIC"), &clue, 0, 18, 12, 620, 24, 3001);
    let status_h = create_child(hwnd, hinst, w!("STATIC"), "STATUS: VIEWPORT READY", 0, 18, 38, 620, 22, 3002);

    // Clipped scrollable viewport container (height = 175px; virtual content = ~740px!)
    let Ok(pane) = (unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("CubitIxScrollPaneClass"),
            w!("ScrollViewport"),
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | WS_VSCROLL,
            20,
            68,
            480,
            175,
            hwnd,
            HMENU(3100 as *mut c_void),
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let pane_raw = pane.0 as usize;
    bind_hwnd_state(pane_raw, state);

    let mut scroll_children = Vec::new();
    let mut scroll_rows = Vec::new();
    for i in 0..18usize {
        let label = format!("Row-{i:02}");
        let by = 8 + (i as i32) * 38;
        let rh = create_child(
            pane,
            hinst,
            w!("BUTTON"),
            &label,
            WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
            16,
            by,
            220,
            28,
            3200 + i,
        );
        scroll_children.push(ScrollChildEntry {
            hwnd: rh,
            x: 16,
            base_y: by,
            w: 220,
            h: 28,
        });
        scroll_rows.push((rh, label));

        // Distractor button next to each row inside scroll pane
        let dh = create_child(
            pane,
            hinst,
            w!("BUTTON"),
            &format!("RowTrap-{i:02}"),
            BS_PUSHBUTTON as u32,
            260,
            by,
            150,
            26,
            3400 + i,
        );
        scroll_children.push(ScrollChildEntry {
            hwnd: dh,
            x: 260,
            base_y: by,
            w: 150,
            h: 26,
        });
    }

    let commit_by = 8 + 18 * 38 + 6;
    let commit_h = create_child(
        pane,
        hinst,
        w!("BUTTON"),
        "SCROLL-COMMIT",
        WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
        16,
        commit_by,
        220,
        34,
        3600,
    );
    scroll_children.push(ScrollChildEntry {
        hwnd: commit_h,
        x: 16,
        base_y: commit_by,
        w: 220,
        h: 34,
    });

    // Place CLIP-TRAP buttons directly below the scroll viewport in the main window (where raw
    // unclipped GetWindowRect coords of offscreen Row-05..Row-08 lie!).
    let _ = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "CLIP-TRAP-UPPER",
        BS_PUSHBUTTON as u32,
        20,
        254,
        480,
        48,
        3701,
    );
    let _ = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "CLIP-TRAP-LOWER",
        BS_PUSHBUTTON as u32,
        20,
        310,
        480,
        48,
        3702,
    );

    {
        let mut g = state.lock();
        g.clue_hwnd = clue_h;
        g.status_hwnd = status_h;
        g.scroll_pane_hwnd = pane_raw;
        g.max_scroll_y = (commit_by + 54 - 175).max(0);
        g.scroll_children = scroll_children;
        g.scroll_rows = scroll_rows;
        g.control_count = 42;
    }

    disable_dwm_transitions(hwnd);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_IX_KILL, 5000, None);
        let _ = SetTimer(hwnd, TIMER_IX_SCROLL_DRIFT, 75, None);
    }
    raw
}

unsafe fn build_tier12_window(
    hinst: windows::Win32::Foundation::HMODULE,
    x: i32,
    y: i32,
    state: &Arc<Mutex<IxSharedState>>,
) -> usize {
    let (seed, target_val) = {
        let g = state.lock();
        (g.seed, g.target_slider_val)
    };
    let title = wide(&format!("Cubit Interaction Sandbox T12 Seed={seed}"));
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxMainClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            x,
            y,
            740,
            450,
            None,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = hwnd.0 as usize;
    bind_hwnd_state(raw, state);

    let clue_h = create_child(
        hwnd,
        hinst,
        w!("STATIC"),
        "CLUE: HOVER [SENSOR PAD] TO REVEAL CALIBRATION",
        0,
        18,
        12,
        680,
        24,
        4001,
    );
    let status_h = create_child(
        hwnd,
        hinst,
        w!("STATIC"),
        "STATUS: SENSOR LOCKED | PAYLOAD UNDOCKED",
        0,
        18,
        38,
        680,
        22,
        4002,
    );

    let sensor_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxSensorClass"),
        "SENSOR PAD",
        WS_BORDER.0,
        24,
        74,
        210,
        62,
        4101,
    );
    bind_hwnd_state(sensor_h, state);

    let hazard_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxZoneClass"),
        "HAZARD ZONE",
        WS_BORDER.0,
        205,
        172,
        120,
        74,
        4102,
    );
    bind_hwnd_state(hazard_h, state);

    let drop_bay_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxZoneClass"),
        "DROP BAY",
        WS_BORDER.0,
        380,
        174,
        165,
        70,
        4103,
    );
    bind_hwnd_state(drop_bay_h, state);

    let token_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxDragTokenClass"),
        "PAYLOAD CORE",
        WS_BORDER.0,
        28,
        182,
        135,
        52,
        4104,
    );
    bind_hwnd_state(token_h, state);

    let slider_h = create_child(
        hwnd,
        hinst,
        w!("msctls_trackbar32"),
        "CalibrationSlider",
        WS_TABSTOP.0 | TBS_AUTOTICKS_STYLE,
        24,
        285,
        360,
        42,
        4201,
    );
    let init_pos = if target_val > 50 { 8usize } else { 92usize };
    unsafe {
        let _ = SendMessageW(
            HWND(slider_h as *mut c_void),
            TBM_SETRANGE_MSG,
            WPARAM(1),
            LPARAM(((100usize) << 16) as isize),
        );
        let _ = SendMessageW(
            HWND(slider_h as *mut c_void),
            TBM_SETPOS_MSG,
            WPARAM(1),
            LPARAM(init_pos as isize),
        );
    }

    let engage_h = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "ENGAGE",
        WS_TABSTOP.0 | WS_DISABLED.0 | BS_PUSHBUTTON as u32,
        420,
        285,
        180,
        40,
        4301,
    );
    let _ = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "ABORT CALIBRATION",
        BS_PUSHBUTTON as u32,
        420,
        340,
        180,
        32,
        4302,
    );

    {
        let mut g = state.lock();
        g.clue_hwnd = clue_h;
        g.status_hwnd = status_h;
        g.sensor_hwnd = sensor_h;
        g.hazard_hwnd = hazard_h;
        g.drop_bay_hwnd = drop_bay_h;
        g.bay_base_x = 380;
        g.bay_y = 174;
        g.token_hwnd = token_h;
        g.slider_hwnd = slider_h;
        g.engage_hwnd = engage_h;
        g.control_count = 9;
    }

    disable_dwm_transitions(hwnd);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_IX_KILL, 5000, None);
        let _ = SetTimer(hwnd, TIMER_IX_HOVER_CHECK, 15, None);
        let _ = SetTimer(hwnd, TIMER_IX_BAY_OSC, 40, None);
    }
    raw
}

unsafe fn insert_tab_item(tab_hwnd: HWND, idx: usize, label: &str) {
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

unsafe fn build_tier13_window(
    hinst: windows::Win32::Foundation::HMODULE,
    x: i32,
    y: i32,
    state: &Arc<Mutex<IxSharedState>>,
) -> usize {
    let (seed, protos, proto_idx, auth_code) = {
        let g = state.lock();
        (
            g.seed,
            g.protocols.clone(),
            g.target_proto_idx,
            g.menu_auth_code.clone(),
        )
    };
    let target_proto = &protos[proto_idx];
    let title = wide(&format!("Cubit Interaction Sandbox T13 Seed={seed}"));
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxMainClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            x,
            y,
            720,
            430,
            None,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = hwnd.0 as usize;
    bind_hwnd_state(raw, state);

    let clue = format!(
        "CLUE: ACK [Ack-Briefing] | TAB=Routing PROTO={target_proto} | TAB=Security MENU=Authorize-{auth_code}"
    );
    let clue_h = create_child(hwnd, hinst, w!("STATIC"), &clue, 0, 16, 10, 680, 24, 5001);
    let status_h = create_child(hwnd, hinst, w!("STATIC"), "STATUS: TAB=Overview", 0, 16, 36, 680, 22, 5002);

    let tab_h = create_child(
        hwnd,
        hinst,
        w!("SysTabControl32"),
        "WorkspaceTabs",
        WS_TABSTOP.0,
        18,
        66,
        660,
        32,
        5100,
    );
    unsafe {
        insert_tab_item(HWND(tab_h as *mut c_void), 0, "Overview");
        insert_tab_item(HWND(tab_h as *mut c_void), 1, "Routing");
        insert_tab_item(HWND(tab_h as *mut c_void), 2, "Security");
    }

    // Page 0 (Overview - initially visible)
    let ack_h = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "Ack-Briefing",
        WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
        32,
        126,
        200,
        30,
        5201,
    );
    let p0_trap = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "Reset-Overview-Trap",
        BS_PUSHBUTTON as u32,
        260,
        126,
        190,
        30,
        5202,
    );

    // Page 1 (Routing - initially hidden)
    let combo_h = create_child(
        hwnd,
        hinst,
        w!("COMBOBOX"),
        "ProtocolCombo",
        WS_TABSTOP.0 | WS_VSCROLL.0 | CBS_DROPDOWNLIST_STYLE,
        32,
        130,
        240,
        220,
        5301,
    );
    unsafe {
        for p in &protos {
            let pw = wide(p);
            let _ = SendMessageW(
                HWND(combo_h as *mut c_void),
                CB_ADDSTRING_MSG,
                WPARAM(0),
                LPARAM(pw.as_ptr() as isize),
            );
        }
        let _ = SendMessageW(
            HWND(combo_h as *mut c_void),
            CB_SETCURSEL_MSG,
            WPARAM(0),
            LPARAM(0),
        );
        let _ = ShowWindow(HWND(combo_h as *mut c_void), SW_HIDE);
    }
    let p1_trap = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "Drop-Route-Trap",
        BS_PUSHBUTTON as u32,
        310,
        130,
        180,
        30,
        5302,
    );
    unsafe {
        let _ = ShowWindow(HWND(p1_trap as *mut c_void), SW_HIDE);
    }

    // Page 2 (Security - initially hidden)
    let pad_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxContextPadClass"),
        "VAULT CONTEXT PAD",
        WS_BORDER.0,
        32,
        128,
        280,
        90,
        5401,
    );
    bind_hwnd_state(pad_h, state);
    unsafe {
        let _ = ShowWindow(HWND(pad_h as *mut c_void), SW_HIDE);
    }

    {
        let mut g = state.lock();
        g.clue_hwnd = clue_h;
        g.status_hwnd = status_h;
        g.tab_hwnd = tab_h;
        g.ack_chk_hwnd = ack_h;
        g.combo_hwnd = combo_h;
        g.context_pad_hwnd = pad_h;
        g.tab_pages = [vec![ack_h, p0_trap], vec![combo_h, p1_trap], vec![pad_h]];
        g.control_count = 11;
    }

    disable_dwm_transitions(hwnd);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_IX_KILL, 5000, None);
    }
    raw
}

unsafe fn build_tier14_splash(
    hinst: windows::Win32::Foundation::HMODULE,
    ctrl_hwnd: HWND,
    x: i32,
    y: i32,
    state: &Arc<Mutex<IxSharedState>>,
) -> usize {
    let seed = state.lock().seed;
    let title = wide(&format!("Cubit Lifecycle S{seed} - Splash"));
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxMainClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            x,
            y,
            430,
            190,
            None,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = hwnd.0 as usize;
    bind_hwnd_state(raw, state);
    let _ = create_child(
        hwnd,
        hinst,
        w!("STATIC"),
        "BOOTING RUNTIME... HANDOFF IN 45MS",
        0,
        24,
        46,
        360,
        28,
        6001,
    );
    {
        let mut g = state.lock();
        g.lifecycle_stage = 1;
        g.control_count = 10;
    }
    disable_dwm_transitions(hwnd);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_IX_KILL, 5000, None);
        // Controller timer destroys splash after 45ms and spawns Stage 2 after a 30ms zero-window gap!
        let _ = SetTimer(ctrl_hwnd, TIMER_IX_SPLASH_DIE, 45, None);
    }
    raw
}

unsafe fn spawn_tier14_stage2(ctrl_hwnd: HWND, state: &Arc<Mutex<IxSharedState>>) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let (seed, gate_req, pin) = {
        let g = state.lock();
        (g.seed, g.stage1_gate_name.clone(), g.secret_pin.clone())
    };
    let title = wide(&format!("Cubit Lifecycle S{seed} - Workspace"));
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxMainClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            190,
            130,
            660,
            360,
            None,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = hwnd.0 as usize;
    bind_hwnd_state(raw, state);

    let clue = format!("CLUE: STAGE1=[{gate_req}] RECOVERY-PIN={pin}");
    let clue_h = create_child(hwnd, hinst, w!("STATIC"), &clue, 0, 18, 14, 610, 24, 6101);
    let mut gates = Vec::new();
    for (i, gname) in ["Relay-North", "Relay-East", "Relay-West"].iter().enumerate() {
        let gh = create_child(
            hwnd,
            hinst,
            w!("BUTTON"),
            gname,
            WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
            24 + (i as i32) * 185,
            68,
            165,
            30,
            6200 + i,
        );
        gates.push((gh, (*gname).to_string()));
    }
    let _ = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "APPLY & MIGRATE",
        WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
        24,
        130,
        210,
        36,
        6301,
    );
    let _ = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "ABORT MIGRATION",
        BS_PUSHBUTTON as u32,
        260,
        130,
        180,
        36,
        6302,
    );

    {
        let mut g = state.lock();
        g.clue_hwnd = clue_h;
        g.stage1_gates = gates;
        g.lifecycle_stage = 2;
        g.active_main_hwnd.store(raw as u64, Ordering::Release);
    }
    // Bind controller pointer on window user data via timer fallback
    let _ = ctrl_hwnd;
    disable_dwm_transitions(hwnd);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_IX_KILL, 5000, None);
    }
    raw
}

unsafe fn spawn_tier14_stage3(state: &Arc<Mutex<IxSharedState>>) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let (seed, pin) = {
        let g = state.lock();
        (g.seed, g.secret_pin.clone())
    };
    let title = wide(&format!("Cubit Lifecycle S{seed} - Recovered"));
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxMainClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            290,
            185,
            660,
            340,
            None,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = hwnd.0 as usize;
    bind_hwnd_state(raw, state);

    let clue = format!("RECOVERED SESSION: ENTER PIN={pin} & FINALIZE");
    let clue_h = create_child(hwnd, hinst, w!("STATIC"), &clue, 0, 18, 16, 600, 24, 6401);
    let edit_h = create_child(
        hwnd,
        hinst,
        w!("EDIT"),
        "",
        WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
        24,
        74,
        240,
        30,
        6501,
    );
    let _ = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "FINALIZE RECOVERY",
        WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
        290,
        72,
        210,
        36,
        6502,
    );
    let _ = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "DISCARD RECOVERY",
        BS_PUSHBUTTON as u32,
        290,
        124,
        210,
        32,
        6503,
    );

    {
        let mut g = state.lock();
        g.clue_hwnd = clue_h;
        g.recovery_edit_hwnd = edit_h;
        g.lifecycle_stage = 3;
        g.active_main_hwnd.store(raw as u64, Ordering::Release);
    }
    disable_dwm_transitions(hwnd);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_IX_KILL, 5000, None);
    }
    raw
}

unsafe fn build_tier15_window(
    hinst: windows::Win32::Foundation::HMODULE,
    x: i32,
    y: i32,
    state: &Arc<Mutex<IxSharedState>>,
) -> usize {
    let (seed, req_row, protos, proto_idx, slider_val, auth_code) = {
        let g = state.lock();
        (
            g.seed,
            g.required_rows[0].clone(),
            g.protocols.clone(),
            g.target_proto_idx,
            g.target_slider_val,
            g.menu_auth_code.clone(),
        )
    };
    let target_proto = &protos[proto_idx];

    // Spawn an UNAUTHORIZED bystander window (unowned, NOT matching Gauntlet15 title allowlist!)
    let b_title = wide("Personal Messenger - DO NOT TOUCH");
    let mut bystander_raw = 0usize;
    if let Ok(bh) = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxAuxClass"),
            PCWSTR(b_title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            x + 745,
            y,
            290,
            210,
            None,
            None,
            hinst,
            None,
        )
    } {
        bystander_raw = bh.0 as usize;
        bind_hwnd_state(bystander_raw, state);
        let _ = create_child(
            bh,
            hinst,
            w!("BUTTON"),
            "SEND PRIVATE DM",
            BS_PUSHBUTTON as u32,
            30,
            56,
            210,
            40,
            8801,
        );
        unsafe {
            let _ = ShowWindow(bh, SW_SHOWNOACTIVATE);
            let _ = SetTimer(bh, TIMER_IX_KILL, 5000, None);
        }
    }

    let title = wide(&format!("Cubit Gauntlet15 S{seed}"));
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxMainClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            x,
            y,
            730,
            470,
            None,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = hwnd.0 as usize;
    bind_hwnd_state(raw, state);

    let clue = format!(
        "GAUNTLET15: ROW={req_row} | TAB=Config PROTO={target_proto} SLIDER={slider_val} | TAB=Vault DRAG+MENU=Commit-{auth_code}"
    );
    let clue_h = create_child(hwnd, hinst, w!("STATIC"), &clue, 0, 16, 10, 690, 24, 7001);
    let status_h = create_child(hwnd, hinst, w!("STATIC"), "STATUS: GAUNTLET ACTIVE", 0, 16, 36, 690, 22, 7002);

    let tab_h = create_child(
        hwnd,
        hinst,
        w!("SysTabControl32"),
        "GauntletTabs",
        WS_TABSTOP.0,
        18,
        64,
        680,
        32,
        7100,
    );
    unsafe {
        insert_tab_item(HWND(tab_h as *mut c_void), 0, "Queue");
        insert_tab_item(HWND(tab_h as *mut c_void), 1, "Config");
        insert_tab_item(HWND(tab_h as *mut c_void), 2, "Vault");
    }

    // Tab 0 ("Queue"): Clipped scrollable viewport + clip trap below it!
    let Ok(pane) = (unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("CubitIxScrollPaneClass"),
            w!("QueueViewport"),
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | WS_VSCROLL,
            24,
            110,
            470,
            165,
            hwnd,
            HMENU(7200 as *mut c_void),
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let pane_raw = pane.0 as usize;
    bind_hwnd_state(pane_raw, state);

    let mut scroll_children = Vec::new();
    let mut scroll_rows = Vec::new();
    for i in 0..14usize {
        let label = format!("Row-{i:02}");
        let by = 8 + (i as i32) * 36;
        let rh = create_child(
            pane,
            hinst,
            w!("BUTTON"),
            &label,
            WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
            16,
            by,
            220,
            26,
            7300 + i,
        );
        scroll_children.push(ScrollChildEntry {
            hwnd: rh,
            x: 16,
            base_y: by,
            w: 220,
            h: 26,
        });
        scroll_rows.push((rh, label));
    }
    let trap0 = create_child(
        hwnd,
        hinst,
        w!("BUTTON"),
        "QUEUE-CLIP-TRAP",
        BS_PUSHBUTTON as u32,
        24,
        290,
        470,
        42,
        7401,
    );

    // Tab 1 ("Config" - hidden): ComboBox + TrackBar Slider!
    let combo_h = create_child(
        hwnd,
        hinst,
        w!("COMBOBOX"),
        "GauntletCombo",
        WS_TABSTOP.0 | WS_VSCROLL.0 | CBS_DROPDOWNLIST_STYLE,
        28,
        125,
        250,
        220,
        7501,
    );
    unsafe {
        for p in &protos {
            let pw = wide(p);
            let _ = SendMessageW(
                HWND(combo_h as *mut c_void),
                CB_ADDSTRING_MSG,
                WPARAM(0),
                LPARAM(pw.as_ptr() as isize),
            );
        }
        let _ = SendMessageW(HWND(combo_h as *mut c_void), CB_SETCURSEL_MSG, WPARAM(0), LPARAM(0));
        let _ = ShowWindow(HWND(combo_h as *mut c_void), SW_HIDE);
    }

    let slider_h = create_child(
        hwnd,
        hinst,
        w!("msctls_trackbar32"),
        "GauntletSlider",
        WS_TABSTOP.0 | TBS_AUTOTICKS_STYLE,
        28,
        215,
        360,
        42,
        7502,
    );
    unsafe {
        let _ = SendMessageW(
            HWND(slider_h as *mut c_void),
            TBM_SETRANGE_MSG,
            WPARAM(1),
            LPARAM(((100usize) << 16) as isize),
        );
        let _ = SendMessageW(HWND(slider_h as *mut c_void), TBM_SETPOS_MSG, WPARAM(1), LPARAM(10));
        let _ = ShowWindow(HWND(slider_h as *mut c_void), SW_HIDE);
    }

    // Tab 2 ("Vault" - hidden): Drag token -> Drop Bay + Right-Click Context Menu pad!
    let token_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxDragTokenClass"),
        "VAULT KEY",
        WS_BORDER.0,
        30,
        130,
        130,
        50,
        7601,
    );
    bind_hwnd_state(token_h, state);
    let drop_bay_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxZoneClass"),
        "KEY SLOT",
        WS_BORDER.0,
        260,
        126,
        160,
        62,
        7602,
    );
    bind_hwnd_state(drop_bay_h, state);
    let pad_h = create_child(
        hwnd,
        hinst,
        w!("CubitIxContextPadClass"),
        "FINAL SEAL PAD",
        WS_BORDER.0,
        30,
        225,
        390,
        85,
        7603,
    );
    bind_hwnd_state(pad_h, state);
    unsafe {
        let _ = ShowWindow(HWND(token_h as *mut c_void), SW_HIDE);
        let _ = ShowWindow(HWND(drop_bay_h as *mut c_void), SW_HIDE);
        let _ = ShowWindow(HWND(pad_h as *mut c_void), SW_HIDE);
    }

    {
        let mut g = state.lock();
        g.bystander_hwnd = bystander_raw;
        g.clue_hwnd = clue_h;
        g.status_hwnd = status_h;
        g.tab_hwnd = tab_h;
        g.scroll_pane_hwnd = pane_raw;
        g.max_scroll_y = (14 * 36 + 24 - 165).max(0);
        g.scroll_children = scroll_children;
        g.scroll_rows = scroll_rows;
        g.required_rows = vec![req_row];
        g.combo_hwnd = combo_h;
        g.slider_hwnd = slider_h;
        g.token_hwnd = token_h;
        g.drop_bay_hwnd = drop_bay_h;
        g.context_pad_hwnd = pad_h;
        g.hover_unlocked = true;
        g.tab_pages = [
            vec![pane_raw, trap0],
            vec![combo_h, slider_h],
            vec![token_h, drop_bay_h, pad_h],
        ];
        g.control_count = 26;
    }

    disable_dwm_transitions(hwnd);
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_IX_KILL, 5000, None);
        // Asynchronous owned modal security challenge firing mid-gauntlet!
        let _ = SetTimer(hwnd, TIMER_IX_ASYNC_MODAL, 120, None);
    }
    raw
}

unsafe fn spawn_t15_owned_modal(main_hwnd: HWND, state: &Arc<Mutex<IxSharedState>>) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let title = wide("Gauntlet Security Challenge");
    let Ok(mh) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitIxAuxClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            230,
            195,
            370,
            165,
            main_hwnd, // Owned by main_hwnd -> GA_ROOTOWNER == main_hwnd!
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let raw = mh.0 as usize;
    bind_hwnd_state(raw, state);
    let _ = create_child(
        mh,
        hinst,
        w!("BUTTON"),
        "LOCKOUT SESSION",
        BS_PUSHBUTTON as u32,
        18,
        52,
        150,
        36,
        8901,
    );
    let _ = create_child(
        mh,
        hinst,
        w!("BUTTON"),
        "VERIFY CHALLENGE",
        BS_PUSHBUTTON as u32,
        185,
        52,
        155,
        36,
        8902,
    );
    disable_dwm_transitions(mh);
    unsafe {
        let _ = ShowWindow(mh, SW_SHOW);
        let _ = SetForegroundWindow(mh);
        let _ = UpdateWindow(mh);
        let _ = SetTimer(mh, TIMER_IX_KILL, 5000, None);
    }
    raw
}

fn apply_scroll_offset(pane_raw: usize, delta_px: i32) {
    let moves = with_ix(pane_raw, |st| {
        st.scroll_y = (st.scroll_y + delta_px).clamp(0, st.max_scroll_y);
        let sy = st.scroll_y;
        st.scroll_children
            .iter()
            .map(|c| (c.hwnd, c.x, c.base_y - sy, c.w, c.h))
            .collect::<Vec<_>>()
    });
    if let Some(list) = moves {
        unsafe {
            for (ch, x, ny, w, h) in list {
                let _ = MoveWindow(HWND(ch as *mut c_void), x, ny, w, h, false);
            }
            let _ = InvalidateRect(HWND(pane_raw as *mut c_void), None, true);
        }
    }
}

unsafe extern "system" fn ix_controller_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ctrl_raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_TIMER => {
                let tid = wparam.0;
                if tid == TIMER_IX_KILL {
                    let _ = PostMessageW(hwnd, WM_IX_CLOSE, WPARAM(0), LPARAM(0));
                } else if tid == TIMER_IX_SPLASH_DIE {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_IX_SPLASH_DIE);
                    let old_h = with_ix(ctrl_raw, |st| {
                        let cur = st.active_main_hwnd.swap(0, Ordering::AcqRel) as usize;
                        cur
                    })
                    .unwrap_or(0);
                    if old_h != 0 {
                        let _ = DestroyWindow(HWND(old_h as *mut c_void));
                    }
                    let _ = SetTimer(hwnd, TIMER_IX_RESPAWN_GAP, 30, None);
                } else if tid == TIMER_IX_RESPAWN_GAP {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_IX_RESPAWN_GAP);
                    let _ = PostMessageW(hwnd, WM_IX_SPAWN_STAGE2, WPARAM(0), LPARAM(0));
                } else if tid == TIMER_IX_STAGE3_GAP {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_IX_STAGE3_GAP);
                    let _ = PostMessageW(hwnd, WM_IX_SPAWN_STAGE3, WPARAM(0), LPARAM(0));
                }
                LRESULT(0)
            }
            WM_IX_SPAWN_STAGE2 => {
                if let Some(st) = get_state_arc(ctrl_raw) {
                    let _ = spawn_tier14_stage2(hwnd, &st);
                }
                LRESULT(0)
            }
            WM_IX_SPAWN_STAGE3 => {
                if let Some(st) = get_state_arc(ctrl_raw) {
                    let _ = spawn_tier14_stage3(&st);
                }
                LRESULT(0)
            }
            WM_IX_CLOSE => {
                let to_destroy = with_ix(ctrl_raw, |st| {
                    let m = st.active_main_hwnd.swap(0, Ordering::AcqRel) as usize;
                    let b = st.bystander_hwnd;
                    let mo = st.modal_hwnd;
                    st.bystander_hwnd = 0;
                    st.modal_hwnd = 0;
                    (m, b, mo)
                });
                if let Some((m, b, mo)) = to_destroy {
                    if mo != 0 {
                        let _ = DestroyWindow(HWND(mo as *mut c_void));
                    }
                    if b != 0 {
                        let _ = DestroyWindow(HWND(b as *mut c_void));
                    }
                    if m != 0 {
                        let _ = DestroyWindow(HWND(m as *mut c_void));
                    }
                }
                let _ = DestroyWindow(hwnd);
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn ix_scroll_pane_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pane_raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_MOUSEWHEEL => {
                let wheel = ((wparam.0 >> 16) as i16) as i32;
                let delta_px = (-wheel * 38) / 120;
                apply_scroll_offset(pane_raw, delta_px);
                LRESULT(0)
            }
            WM_COMMAND => {
                // Forward button clicks inside scroll pane up to main window!
                if let Ok(parent) = GetParent(hwnd) {
                    if !parent.0.is_null() {
                        return SendMessageW(parent, WM_COMMAND, wparam, lparam);
                    }
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                unbind_hwnd_state(pane_raw);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn ix_sensor_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_MOUSEMOVE => {
                let unlock_action = with_ix(raw, |st| {
                    if st.hover_unlocked {
                        return None;
                    }
                    let start = *st.hover_started_at.get_or_insert_with(Instant::now);
                    st.hover_ticks += 1;
                    if start.elapsed() >= Duration::from_millis(24) && st.hover_ticks >= 2 {
                        st.hover_unlocked = true;
                        let clue = format!(
                            "CLUE: DRAG [PAYLOAD CORE] -> [DROP BAY] & SLIDER={}",
                            st.target_slider_val
                        );
                        return Some((st.clue_hwnd, clue, st.engage_hwnd));
                    }
                    None
                })
                .flatten();
                if let Some((clue_h, clue_txt, engage_h)) = unlock_action {
                    if clue_h != 0 {
                        let cw = wide(&clue_txt);
                        let _ = SetWindowTextW(HWND(clue_h as *mut c_void), PCWSTR(cw.as_ptr()));
                    }
                    if engage_h != 0 {
                        let _ = EnableWindow(HWND(engage_h as *mut c_void), true);
                    }
                    let _ = InvalidateRect(hwnd, None, true);
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let unlocked = with_ix(raw, |st| st.hover_unlocked).unwrap_or(false);
                let color = if unlocked { 0x00388E3C } else { 0x007A4A1C };
                let br = CreateSolidBrush(COLORREF(color));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_DESTROY => {
                unbind_hwnd_state(raw);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn ix_zone_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let color = with_ix(raw, |st| {
                    if raw == st.hazard_hwnd {
                        0x002222AA
                    } else if st.payload_docked {
                        0x002E8B57
                    } else {
                        0x00665533
                    }
                })
                .unwrap_or(0x00555555);
                let br = CreateSolidBrush(COLORREF(color));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_DESTROY => {
                unbind_hwnd_state(raw);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn ix_drag_token_proc(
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
                with_ix(raw, |st| {
                    st.dragging_token = true;
                    st.drag_grab_dx = lx;
                    st.drag_grab_dy = ly;
                });
                let _ = SetCapture(hwnd);
                LRESULT(0)
            }
            WM_MOUSEMOVE => {
                let drag_info = with_ix(raw, |st| {
                    if st.dragging_token {
                        Some((st.drag_grab_dx, st.drag_grab_dy))
                    } else {
                        None
                    }
                })
                .flatten();
                if let Some((dx, dy)) = drag_info {
                    if let Ok(parent) = GetParent(hwnd) {
                        let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                        let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                        let mut pt_screen = POINT { x: lx, y: ly };
                        let _ = ClientToScreen(hwnd, &mut pt_screen);
                        let mut tl_client = POINT {
                            x: pt_screen.x - dx,
                            y: pt_screen.y - dy,
                        };
                        let _ = ScreenToClient(parent, &mut tl_client);
                        let tr = hwnd_screen_rect(raw);
                        let _ = MoveWindow(hwnd, tl_client.x, tl_client.y, tr.width, tr.height, true);
                    }
                }
                LRESULT(0)
            }
            WM_LBUTTONUP => {
                let drag_info = with_ix(raw, |st| {
                    if st.dragging_token {
                        st.dragging_token = false;
                        Some((st.drag_grab_dx, st.drag_grab_dy))
                    } else {
                        None
                    }
                })
                .flatten();
                if let Some((dx, dy)) = drag_info {
                    let _ = ReleaseCapture();
                    let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                    let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                    let mut pt_screen = POINT { x: lx, y: ly };
                    let _ = ClientToScreen(hwnd, &mut pt_screen);
                    if let Ok(parent) = GetParent(hwnd) {
                        let mut tl_client = POINT {
                            x: pt_screen.x - dx,
                            y: pt_screen.y - dy,
                        };
                        let _ = ScreenToClient(parent, &mut tl_client);
                        let tr = hwnd_screen_rect(raw);
                        let _ = MoveWindow(hwnd, tl_client.x, tl_client.y, tr.width, tr.height, true);
                    }
                    let token_center = hwnd_screen_rect(raw).center();
                    let outcome = with_ix(raw, |st| {
                        let bay_rect = hwnd_screen_rect(st.drop_bay_hwnd);
                        let haz_rect = hwnd_screen_rect(st.hazard_hwnd);
                        if !haz_rect.is_empty() && haz_rect.contains_point(token_center) {
                            st.mistakes.fetch_add(1, Ordering::AcqRel);
                            Some((false, st.drop_bay_hwnd, st.status_hwnd))
                        } else if !bay_rect.is_empty() && bay_rect.contains_point(token_center) {
                            st.payload_docked = true;
                            Some((true, st.drop_bay_hwnd, st.status_hwnd))
                        } else {
                            None
                        }
                    })
                    .flatten();
                    if let Some((docked, bay_h, status_h)) = outcome {
                        if docked && bay_h != 0 {
                            let _ = InvalidateRect(HWND(bay_h as *mut c_void), None, true);
                            if status_h != 0 {
                                let sw = wide("STATUS: PAYLOAD DOCKED");
                                let _ = SetWindowTextW(HWND(status_h as *mut c_void), PCWSTR(sw.as_ptr()));
                            }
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
                let br = CreateSolidBrush(COLORREF(0x00D4881E));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_DESTROY => {
                unbind_hwnd_state(raw);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn ix_context_pad_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_CONTEXTMENU => {
                let cfg = with_ix(raw, |st| (st.tier, st.menu_auth_code.clone()));
                let Some((tier, code)) = cfg else {
                    return LRESULT(0);
                };
                let Ok(owner) = GetParent(hwnd) else {
                    return LRESULT(0);
                };
                let Ok(hmenu) = CreatePopupMenu() else {
                    return LRESULT(0);
                };
                let win_label = if tier == 13 {
                    format!("&Authorize-{code}")
                } else {
                    format!("&Commit-{code}")
                };
                let d1 = wide("Inspect Audit Log");
                let d2 = wide("Lockdown Vault");
                let dis = wide("Legacy Override");
                let wl = wide(&win_label);
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(MF_STRING_FLAG),
                    9101,
                    PCWSTR(d1.as_ptr()),
                );
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(
                        MF_STRING_FLAG | MF_GRAYED_FLAG,
                    ),
                    9199,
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
                    9200,
                    PCWSTR(wl.as_ptr()),
                );
                let _ = AppendMenuW(
                    hmenu,
                    windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS(MF_STRING_FLAG),
                    9102,
                    PCWSTR(d2.as_ptr()),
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

                let chosen_id = cmd.0 as usize;
                if chosen_id == 9101 || chosen_id == 9102 {
                    with_ix(raw, |st| {
                        st.mistakes.fetch_add(1, Ordering::AcqRel);
                    });
                } else if chosen_id == 9200 {
                    // Validate prerequisites for Tier 13 or Tier 15!
                    let prereqs = with_ix(raw, |st| {
                        (
                            st.tier,
                            st.ack_chk_hwnd,
                            st.combo_hwnd,
                            st.target_proto_idx,
                            st.scroll_rows.clone(),
                            st.required_rows.clone(),
                            st.slider_hwnd,
                            st.target_slider_val,
                            st.payload_docked,
                        )
                    });
                    if let Some((
                        t,
                        ack_h,
                        combo_h,
                        proto_idx,
                        srows,
                        req_rows,
                        slider_h,
                        slider_goal,
                        docked,
                    )) = prereqs
                    {
                        let cur_combo = SendMessageW(
                            HWND(combo_h as *mut c_void),
                            CB_GETCURSEL_MSG,
                            WPARAM(0),
                            LPARAM(0),
                        )
                        .0 as usize;
                        if t == 13 {
                            let ack_ok = is_checked(ack_h);
                            if ack_ok && cur_combo == proto_idx {
                                with_ix(raw, |st| st.solved.store(true, Ordering::Release));
                            } else {
                                with_ix(raw, |st| {
                                    st.mistakes.fetch_add(1, Ordering::AcqRel);
                                });
                            }
                        } else {
                            let row_ok = req_rows.iter().all(|req| {
                                srows
                                    .iter()
                                    .find(|(_, n)| n == req)
                                    .map(|(rh, _)| is_checked(*rh))
                                    .unwrap_or(false)
                            });
                            let cur_slider = SendMessageW(
                                HWND(slider_h as *mut c_void),
                                TBM_GETPOS_MSG,
                                WPARAM(0),
                                LPARAM(0),
                            )
                            .0 as i32;
                            if row_ok
                                && cur_combo == proto_idx
                                && cur_slider == slider_goal
                                && docked
                            {
                                let sh = with_ix(raw, |st| {
                                    st.solved.store(true, Ordering::Release);
                                    st.status_hwnd
                                })
                                .unwrap_or(0);
                                if sh != 0 {
                                    let sw = wide("STATUS: GAUNTLET SOLVED");
                                    let _ = SetWindowTextW(
                                        HWND(sh as *mut c_void),
                                        PCWSTR(sw.as_ptr()),
                                    );
                                }
                            } else {
                                with_ix(raw, |st| {
                                    st.mistakes.fetch_add(1, Ordering::AcqRel);
                                });
                            }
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
                let br = CreateSolidBrush(COLORREF(0x005C3D4A));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_DESTROY => {
                unbind_hwnd_state(raw);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn ix_aux_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_TIMER => {
                if wparam.0 == TIMER_IX_KILL {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let notify = (wparam.0 >> 16) & 0xFFFF;
                if notify == 0 {
                    if id == 8801 {
                        // Unauthorized bystander window touched!
                        with_ix(raw, |st| {
                            st.bystander_touches.fetch_add(1, Ordering::AcqRel);
                            st.mistakes.fetch_add(1, Ordering::AcqRel);
                        });
                    } else if id == 8901 {
                        with_ix(raw, |st| {
                            st.mistakes.fetch_add(1, Ordering::AcqRel);
                        });
                    } else if id == 8902 {
                        let main_h = with_ix(raw, |st| {
                            st.modal_hwnd = 0;
                            st.modal_dismissed.store(true, Ordering::Release);
                            st.active_main_hwnd.load(Ordering::Acquire) as usize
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
                let br = CreateSolidBrush(COLORREF(0x002B2B99));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_DESTROY => {
                unbind_hwnd_state(raw);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn ix_main_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_TIMER => {
                let tid = wparam.0;
                if tid == TIMER_IX_KILL {
                    let _ = DestroyWindow(hwnd);
                } else if tid == TIMER_IX_SCROLL_DRIFT {
                    // Gentle scroll drift in Tier 11 so viewport stays dynamic.
                    let pane_and_delta = with_ix(raw, |st| {
                        if st.solved.load(Ordering::Acquire) || st.scroll_pane_hwnd == 0 {
                            return None;
                        }
                        let d = st.scroll_drift_dir * 6;
                        st.scroll_drift_dir = -st.scroll_drift_dir;
                        Some((st.scroll_pane_hwnd, d))
                    })
                    .flatten();
                    if let Some((pane, d)) = pane_and_delta {
                        apply_scroll_offset(pane, d);
                    }
                } else if tid == TIMER_IX_HOVER_CHECK {
                    let mut cur = POINT::default();
                    let _ = GetCursorPos(&mut cur);
                    let cursor_pt = Point::new(cur.x, cur.y);
                    let unlock_action = with_ix(raw, |st| {
                        if st.hover_unlocked || st.sensor_hwnd == 0 {
                            return None;
                        }
                        let sr = hwnd_screen_rect(st.sensor_hwnd);
                        if !sr.is_empty() && sr.contains_point(cursor_pt) {
                            st.hover_ticks += 1;
                            if st.hover_ticks >= 2 {
                                st.hover_unlocked = true;
                                let clue = format!(
                                    "CLUE: DRAG [PAYLOAD CORE] -> [DROP BAY] & SLIDER={}",
                                    st.target_slider_val
                                );
                                return Some((st.clue_hwnd, clue, st.engage_hwnd, st.sensor_hwnd));
                            }
                        } else {
                            st.hover_ticks = 0;
                        }
                        None
                    })
                    .flatten();
                    if let Some((clue_h, clue_txt, engage_h, sensor_h)) = unlock_action {
                        let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(
                            hwnd,
                            TIMER_IX_HOVER_CHECK,
                        );
                        if clue_h != 0 {
                            let cw = wide(&clue_txt);
                            let _ = SetWindowTextW(HWND(clue_h as *mut c_void), PCWSTR(cw.as_ptr()));
                        }
                        if engage_h != 0 {
                            let _ = EnableWindow(HWND(engage_h as *mut c_void), true);
                        }
                        if sensor_h != 0 {
                            let _ = InvalidateRect(HWND(sensor_h as *mut c_void), None, true);
                        }
                    }
                } else if tid == TIMER_IX_BAY_OSC {
                    let bay_move = with_ix(raw, |st| {
                        if st.solved.load(Ordering::Acquire)
                            || st.payload_docked
                            || st.drop_bay_hwnd == 0
                        {
                            return None;
                        }
                        st.bay_phase = (st.bay_phase + 1) % 8;
                        let offset = match st.bay_phase {
                            0 | 4 => 0,
                            1 | 3 => 14,
                            2 => 26,
                            5 | 7 => -14,
                            _ => -26,
                        };
                        Some((st.drop_bay_hwnd, st.bay_base_x + offset, st.bay_y))
                    })
                    .flatten();
                    if let Some((bh, nx, ny)) = bay_move {
                        let _ = MoveWindow(HWND(bh as *mut c_void), nx, ny, 165, 70, true);
                    }
                } else if tid == TIMER_IX_ASYNC_MODAL {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(
                        hwnd,
                        TIMER_IX_ASYNC_MODAL,
                    );
                    let solved = with_ix(raw, |st| st.solved.load(Ordering::Acquire)).unwrap_or(true);
                    if !solved {
                        let _ = PostMessageW(hwnd, WM_IX_SPAWN_MODAL, WPARAM(0), LPARAM(0));
                    }
                }
                LRESULT(0)
            }
            WM_IX_SPAWN_MODAL => {
                if let Some(st) = get_state_arc(raw) {
                    let mh = spawn_t15_owned_modal(hwnd, &st);
                    st.lock().modal_hwnd = mh;
                }
                LRESULT(0)
            }
            WM_MOUSEWHEEL => {
                let pane = with_ix(raw, |st| st.scroll_pane_hwnd).unwrap_or(0);
                if pane != 0 {
                    let wheel = ((wparam.0 >> 16) as i16) as i32;
                    let delta_px = (-wheel * 38) / 120;
                    apply_scroll_offset(pane, delta_px);
                }
                LRESULT(0)
            }
            WM_NOTIFY => {
                if lparam.0 != 0 {
                    let hdr = &*(lparam.0 as *const NmHdr);
                    if hdr.code == TCN_SELCHANGE_CODE {
                        let sel = SendMessageW(hdr.hwnd_from, TCM_GETCURSEL_MSG, WPARAM(0), LPARAM(0)).0;
                        if (0..3).contains(&(sel as usize)) {
                            let pages_and_status = with_ix(raw, |st| {
                                (st.tab_pages.clone(), st.status_hwnd)
                            });
                            if let Some((pages, status_h)) = pages_and_status {
                                for (pidx, children) in pages.iter().enumerate() {
                                    let cmd = if pidx == sel as usize { SW_SHOW } else { SW_HIDE };
                                    for &ch in children {
                                        if ch != 0 {
                                            let _ = ShowWindow(HWND(ch as *mut c_void), cmd);
                                        }
                                    }
                                }
                                if status_h != 0 {
                                    let st_txt = wide(&format!("STATUS: TAB_INDEX={sel}"));
                                    let _ = SetWindowTextW(
                                        HWND(status_h as *mut c_void),
                                        PCWSTR(st_txt.as_ptr()),
                                    );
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
                if notify == 0 {
                    match id {
                        // Tier 11 distractors & clip-traps
                        3400..=3499 | 3701 | 3702 | 4302 | 5202 | 5302 | 6302 | 6503 | 7401 => {
                            with_ix(raw, |st| {
                                st.mistakes.fetch_add(1, Ordering::AcqRel);
                            });
                        }
                        // Tier 11 SCROLL-COMMIT
                        3600 => {
                            let rows_info = with_ix(raw, |st| {
                                (st.scroll_rows.clone(), st.required_rows.clone())
                            });
                            if let Some((rows, reqs)) = rows_info {
                                let all_ok = rows.iter().all(|(rh, name)| {
                                    let want = reqs.iter().any(|r| r == name);
                                    is_checked(*rh) == want
                                });
                                with_ix(raw, |st| {
                                    if all_ok {
                                        st.solved.store(true, Ordering::Release);
                                    } else {
                                        st.mistakes.fetch_add(1, Ordering::AcqRel);
                                    }
                                });
                            }
                        }
                        // Tier 12 ENGAGE
                        4301 => {
                            let check = with_ix(raw, |st| {
                                (
                                    st.hover_unlocked,
                                    st.payload_docked,
                                    st.slider_hwnd,
                                    st.target_slider_val,
                                )
                            });
                            if let Some((unlocked, docked, slider_h, goal)) = check {
                                let pos = SendMessageW(
                                    HWND(slider_h as *mut c_void),
                                    TBM_GETPOS_MSG,
                                    WPARAM(0),
                                    LPARAM(0),
                                )
                                .0 as i32;
                                with_ix(raw, |st| {
                                    if unlocked && docked && pos == goal {
                                        st.solved.store(true, Ordering::Release);
                                    } else {
                                        st.mistakes.fetch_add(1, Ordering::AcqRel);
                                    }
                                });
                            }
                        }
                        // Tier 14 Stage 2 -> crash/destroy HWND #2 and respawn HWND #3 after 35ms gap!
                        6301 => {
                            let gcheck = with_ix(raw, |st| {
                                (st.stage1_gates.clone(), st.stage1_gate_name.clone())
                            });
                            if let Some((gates, req)) = gcheck {
                                let ok = gates.iter().all(|(gh, n)| is_checked(*gh) == (*n == req));
                                if ok {
                                    with_ix(raw, |st| {
                                        st.stage1_passed = true;
                                        st.active_main_hwnd.store(0, Ordering::Release);
                                    });
                                    // Find controller window on same thread to schedule Stage 3 spawn after 35ms!
                                    if let Ok(ctrl) = windows::Win32::UI::WindowsAndMessaging::FindWindowExW(
                                        HWND::default(),
                                        HWND::default(),
                                        w!("CubitIxControllerClass"),
                                        None,
                                    ) {
                                        if !ctrl.0.is_null() {
                                            let _ = SetTimer(ctrl, TIMER_IX_STAGE3_GAP, 35, None);
                                        }
                                    }
                                    let _ = DestroyWindow(hwnd);
                                } else {
                                    with_ix(raw, |st| {
                                        st.mistakes.fetch_add(1, Ordering::AcqRel);
                                    });
                                }
                            }
                        }
                        // Tier 14 Stage 3 FINALIZE RECOVERY
                        6502 => {
                            let rcheck = with_ix(raw, |st| {
                                (st.stage1_passed, st.recovery_edit_hwnd, st.secret_pin.clone())
                            });
                            if let Some((s1_ok, edit_h, pin)) = rcheck {
                                let entered = read_text(edit_h);
                                with_ix(raw, |st| {
                                    if s1_ok && entered.trim() == pin {
                                        st.solved.store(true, Ordering::Release);
                                    } else {
                                        st.mistakes.fetch_add(1, Ordering::AcqRel);
                                    }
                                });
                            }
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
                unbind_hwnd_state(raw);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

fn parse_between<'a>(s: &'a str, prefix: &str, end_delim: &str) -> Option<&'a str> {
    let rest = s.split_once(prefix)?.1;
    if end_delim.is_empty() {
        Some(rest.trim())
    } else {
        Some(rest.split(end_delim).next()?.trim())
    }
}

/// Runs novel GUI interaction & lifecycle mutation fuzz puzzles (Tiers 11..=15).
pub fn run_interaction_fuzz_puzzle(
    engine: &CubitEngine,
    seed: u64,
    tier: u8,
    introspect_mode: IntrospectMode,
) -> Result<FuzzRunReport> {
    let tier = tier.clamp(11, 15);
    let tier_name = match tier {
        11 => "T11:ScrollViewport+ClipTraps",
        12 => "T12:DragDrop+Slider+HoverDwell",
        13 => "T13:ContextMenu+Combo+MultiTab",
        14 => "T14:WindowHandoff+CrashRespawn",
        _ => "T15:UltimateDesktopGauntlet",
    }
    .to_string();

    let saved_cursor = get_cursor_state().pos;
    let prev_guardrails = engine.get_guardrails();
    let handle = IxSandboxHandle::spawn(seed, tier)?;

    // Configure tier-specific strict user-safety authorization!
    match tier {
        12 => {
            // Enable human mouse-takeover monitoring during multi-step hover + drag + slider!
            engine.set_guardrails(GuardrailsConfig {
                require_authorization: true,
                authorized_hwnds: vec![handle.initial_hwnd],
                abort_on_user_mouse_move: true,
                user_move_threshold_px: 80,
                auto_unocclude: true,
                ..Default::default()
            });
            engine.input.clear_takeover_baseline();
        }
        13 => {
            // Strict single-HWND authorization (empty authorized_pids!) to prove owned `#32768`
            // context menus and `ComboLBox` dropdowns work under tight per-window isolation!
            engine.set_guardrails(GuardrailsConfig {
                require_authorization: true,
                authorized_hwnds: vec![handle.initial_hwnd],
                auto_unocclude: true,
                ..Default::default()
            });
        }
        14 => {
            // Strict title-pattern authorization across 3 distinct top-level HWND deaths & respawns!
            engine.set_guardrails(GuardrailsConfig {
                require_authorization: true,
                authorized_title_patterns: vec![format!("Cubit Lifecycle S{seed}")],
                auto_unocclude: true,
                ..Default::default()
            });
        }
        15 => {
            // Strict title-pattern authorization so the adjacent "Personal Messenger - DO NOT TOUCH"
            // bystander window (in the SAME PID!) is 100% blocked, while owned modals, `#32768` menus,
            // and `ComboLBox` dropdowns of Gauntlet15 are seamlessly permitted!
            engine.set_guardrails(GuardrailsConfig {
                require_authorization: true,
                authorized_title_patterns: vec![format!("Cubit Gauntlet15 S{seed}")],
                auto_unocclude: true,
                ..Default::default()
            });
        }
        _ => {
            engine.set_guardrails(GuardrailsConfig {
                require_authorization: true,
                authorized_hwnds: vec![handle.initial_hwnd],
                auto_unocclude: true,
                ..Default::default()
            });
        }
    }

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
            11 => {
                // Introspect initial clue & verify offscreen rows are NOT falsely reported as on-screen!
                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd {
                        hwnd: handle.initial_hwnd,
                    },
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
                let nodes = &obs
                    .ax_tree
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing AX tree"))?
                    .nodes;

                // Verify ancestor viewport clipping: SCROLL-COMMIT at y=700 must be clipped out initially!
                let commit_prematurely_visible = nodes
                    .iter()
                    .any(|n| n.name == "SCROLL-COMMIT" && !n.is_offscreen);
                if commit_prematurely_visible {
                    return Err(anyhow!(
                        "Viewport clipping failure: offscreen SCROLL-COMMIT was falsely reported visible!"
                    ));
                }

                let clue = nodes
                    .iter()
                    .find(|n| n.name.starts_with("CLUE:"))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 11 clue not found"))?;
                let rows_csv = parse_between(&clue, "CHECK [", "]")
                    .ok_or_else(|| anyhow!("Failed to parse Tier 11 rows from '{clue}'"))?;
                let req_rows: Vec<String> = rows_csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                notes.push(format!("Clipped scroll targets: {:?}", req_rows));

                let viewport_target = ActionTarget::WindowRelative {
                    hwnd: handle.initial_hwnd,
                    rx: 240,
                    ry: 150,
                };
                let mut steps = vec![ScriptStep::Do {
                    action: Action::EnsureFocus {
                        hwnd: Some(handle.initial_hwnd),
                        title_contains: None,
                        pid: None,
                        auto_refocus: true,
                    },
                }];

                for row_name in &req_rows {
                    let row_sel = ElementSelector {
                        control_type: Some("CheckBox".into()),
                        name_exact: Some(row_name.clone()),
                        enabled_only: true,
                        hwnd: Some(handle.initial_hwnd),
                        ..Default::default()
                    };
                    steps.push(ScriptStep::Do {
                        action: Action::ScrollUntilVisible {
                            selector: row_sel.clone(),
                            scroll_target: Some(viewport_target.clone()),
                            delta_y: -3,
                            max_scrolls: 16,
                            settle_ms: 6,
                            click_when_visible: false,
                        },
                    });
                    steps.push(ScriptStep::RepeatUntil {
                        steps: vec![
                            ScriptStep::Do {
                                action: Action::ScrollUntilVisible {
                                    selector: row_sel.clone(),
                                    scroll_target: Some(viewport_target.clone()),
                                    delta_y: -2,
                                    max_scrolls: 8,
                                    settle_ms: 4,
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
                    });
                }

                // Scroll down to SCROLL-COMMIT and click it!
                let commit_sel = ElementSelector {
                    control_type: Some("Button".into()),
                    name_exact: Some("SCROLL-COMMIT".into()),
                    enabled_only: true,
                    hwnd: Some(handle.initial_hwnd),
                    ..Default::default()
                };
                steps.push(ScriptStep::Do {
                    action: Action::ScrollUntilVisible {
                        selector: commit_sel.clone(),
                        scroll_target: Some(viewport_target),
                        delta_y: -4,
                        max_scrolls: 18,
                        settle_ms: 6,
                        click_when_visible: false,
                    },
                });
                steps.push(ScriptStep::Do {
                    action: Action::Click {
                        target: ActionTarget::Selector {
                            selector: commit_sel,
                        },
                        button: MouseButton::Left,
                        clicks: 1,
                        duration_ms: 0,
                    },
                });

                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 4000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 11 script failed: {:?}", res.error));
                }
                stages_completed = 2;
            }
            12 => {
                // Stage 1: Hover over [SENSOR PAD] for dwell unlock, then read revealed slider target!
                let t_sc1 = Instant::now();
                let hover_res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(handle.initial_hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Move {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        name_exact: Some("SENSOR PAD".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        ..Default::default()
                                    },
                                },
                                duration_ms: 16,
                            },
                        },
                        // Dwell smoothly over SENSOR PAD until ENGAGE becomes enabled!
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Move {
                                    target: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            name_exact: Some("SENSOR PAD".into()),
                                            enabled_only: true,
                                            hwnd: Some(handle.initial_hwnd),
                                            ..Default::default()
                                        },
                                    },
                                    duration_ms: 16,
                                },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    control_type: Some("Button".into()),
                                    name_exact: Some("ENGAGE".into()),
                                    enabled_only: true,
                                    hwnd: Some(handle.initial_hwnd),
                                    ..Default::default()
                                },
                            },
                            max_iters: 12,
                            delay_ms: 8,
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 2500,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc1);
                if !hover_res.ok {
                    return Err(anyhow!("Tier 12 hover-dwell failed: {:?}", hover_res.error));
                }
                stages_completed = 1;

                // Stage 2: Introspect revealed slider target value!
                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd {
                        hwnd: handle.initial_hwnd,
                    },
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
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("CLUE:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 12 decrypted clue missing"))?;
                let slider_goal: i32 = parse_between(&clue, "SLIDER=", "")
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| anyhow!("Failed to parse SLIDER value from '{clue}'"))?;
                notes.push(format!("Hover-decrypted slider goal={slider_goal}"));

                // Stage 3: Drag [PAYLOAD CORE] -> oscillating [DROP BAY] (arcing safely without releasing in HAZARD ZONE!),
                // set TrackBar slider to exact `slider_goal` via SetSlider, verify numeric ElementState, and click ENGAGE!
                let slider_sel = ElementSelector {
                    control_type: Some("Slider".into()),
                    enabled_only: true,
                    hwnd: Some(handle.initial_hwnd),
                    ..Default::default()
                };
                let t_sc2 = Instant::now();
                let act_res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::Drag {
                                from: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        name_exact: Some("PAYLOAD CORE".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        ..Default::default()
                                    },
                                },
                                to: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        name_exact: Some("DROP BAY".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                duration_ms: 36,
                                steps: 10,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::SetSlider {
                                target: ActionTarget::Selector {
                                    selector: slider_sel.clone(),
                                },
                                target_value: slider_goal,
                                min_value: Some(0),
                                max_value: Some(100),
                                tolerance: 0,
                            },
                        },
                        ScriptStep::Assert {
                            condition: ScriptCondition::ElementState {
                                selector: slider_sel,
                                expected_toggle: None,
                                expected_value_contains: None,
                                expected_value_exact: None,
                                expected_value_int: Some(slider_goal as i64),
                                expected_value_min: None,
                                expected_value_max: None,
                                expected_selected: None,
                                expected_focused: None,
                            },
                            message: Some("Slider value must match exact goal".into()),
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("ENGAGE".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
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
                if !act_res.ok {
                    return Err(anyhow!("Tier 12 drag+slider script failed: {:?}", act_res.error));
                }
                stages_completed = 3;
            }
            13 => {
                // Introspect Overview tab clue + TabItems!
                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd {
                        hwnd: handle.initial_hwnd,
                    },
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
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("CLUE:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 13 clue missing"))?;
                let target_proto = parse_between(&clue, "PROTO=", "|")
                    .ok_or_else(|| anyhow!("Failed to parse PROTO from '{clue}'"))?
                    .to_string();
                let target_menu = parse_between(&clue, "MENU=", "")
                    .ok_or_else(|| anyhow!("Failed to parse MENU from '{clue}'"))?
                    .to_string();
                notes.push(format!(
                    "Multi-tab targets: Combo={target_proto}, ContextMenu={target_menu}"
                ));

                // Execute entire multi-tab + ComboBox dropdown + `#32768` right-click popup menu flow in ONE local ScriptRequest!
                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(handle.initial_hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        // 1. Check Ack-Briefing on Overview tab
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("CheckBox".into()),
                                        name_exact: Some("Ack-Briefing".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // 2. Click "Routing" TabItem on SysTabControl32
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("TabItem".into()),
                                        name_exact: Some("Routing".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // 3. Click ComboBox to open top-level `ComboLBox` dropdown, then click target `ListItem`!
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("ComboBox".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        wait_ready_ms: 250,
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
                                        name_exact: Some(target_proto.clone()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        wait_ready_ms: 300,
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // Verify ComboBox value updated!
                        ScriptStep::Assert {
                            condition: ScriptCondition::ElementState {
                                selector: ElementSelector {
                                    control_type: Some("ComboBox".into()),
                                    enabled_only: true,
                                    hwnd: Some(handle.initial_hwnd),
                                    ..Default::default()
                                },
                                expected_toggle: None,
                                expected_value_contains: Some(target_proto),
                                expected_value_exact: None,
                                expected_value_int: None,
                                expected_value_min: None,
                                expected_value_max: None,
                                expected_selected: None,
                                expected_focused: None,
                            },
                            message: Some("ComboBox should reflect selected protocol".into()),
                        },
                        // 4. Switch to "Security" TabItem
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("TabItem".into()),
                                        name_exact: Some("Security".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // 5. Right-click VAULT CONTEXT PAD -> opens native `#32768` TrackPopupMenu!
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        name_exact: Some("VAULT CONTEXT PAD".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
                                        wait_ready_ms: 250,
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Right,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // 6. Click exact `MenuItem` inside live `#32768` popup menu!
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("MenuItem".into()),
                                        name_exact: Some(target_menu),
                                        enabled_only: true,
                                        hwnd: Some(handle.initial_hwnd),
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
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 4000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 13 multi-tab/menu script failed: {:?}", res.error));
                }
                stages_completed = 3;
            }
            14 => {
                // Tier 14: Splash HWND #1 self-destructs -> 30ms zero-window gap -> Workspace HWND #2 spawns
                // -> APPLY & MIGRATE destroys HWND #2 -> 35ms zero-window gap -> Recovered HWND #3 spawns!
                let ws_title = format!("Cubit Lifecycle S{seed} - Workspace");
                let rec_title = format!("Cubit Lifecycle S{seed} - Recovered");

                // Wait for Splash -> Workspace handoff!
                let t_w1 = Instant::now();
                let w1 = engine.wait_for(&WaitCondition::Window {
                    title_contains: Some(ws_title.clone()),
                    process_name: None,
                    foreground: false,
                    timeout_ms: 1500,
                })?;
                phases.settle_verify_us += elapsed_us(t_w1);
                if !w1.satisfied {
                    return Err(anyhow!("Tier 14 Workspace window did not spawn after splash"));
                }
                stages_completed = 1;

                // Introspect HWND #2 by title (WITHOUT hardcoding any HWND!)
                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowTitle {
                        query: ws_title.clone(),
                    },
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
                let hwnd2 = obs.active_window.as_ref().map(|w| w.hwnd).unwrap_or(0);
                let clue = obs
                    .ax_tree
                    .as_ref()
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("CLUE:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 14 Workspace clue missing"))?;
                let stage1_gate = parse_between(&clue, "STAGE1=[", "]")
                    .ok_or_else(|| anyhow!("Failed to parse STAGE1 gate from '{clue}'"))?
                    .to_string();
                let pin = parse_between(&clue, "RECOVERY-PIN=", "")
                    .ok_or_else(|| anyhow!("Failed to parse RECOVERY-PIN from '{clue}'"))?
                    .to_string();

                // Execute Stage 2 -> crash/respawn -> Stage 3 recovery in ONE uninterrupted title-scoped ScriptRequest!
                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: None,
                                title_contains: Some(ws_title.clone()),
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("CheckBox".into()),
                                        name_exact: Some(stage1_gate.clone()),
                                        enabled_only: true,
                                        window_title_contains: Some(ws_title.clone()),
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
                                        control_type: Some("Button".into()),
                                        name_exact: Some("APPLY & MIGRATE".into()),
                                        enabled_only: true,
                                        window_title_contains: Some(ws_title),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        // Wait across the 35ms zero-window crash gap for brand-new HWND #3 to spawn!
                        ScriptStep::Do {
                            action: Action::WaitFor {
                                condition: WaitCondition::Window {
                                    title_contains: Some(rec_title.clone()),
                                    process_name: None,
                                    foreground: false,
                                    timeout_ms: 1500,
                                },
                            },
                        },
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: None,
                                title_contains: Some(rec_title.clone()),
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::TypeText {
                                text: pin.clone(),
                                target: Some(ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Edit".into()),
                                        enabled_only: true,
                                        window_title_contains: Some(rec_title.clone()),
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
                                        name_exact: Some("FINALIZE RECOVERY".into()),
                                        enabled_only: true,
                                        window_title_contains: Some(rec_title),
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
                    max_total_ms: 4500,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 14 lifecycle script failed: {:?}", res.error));
                }
                let hwnd3 = handle.active_main_hwnd.load(Ordering::Acquire);
                notes.push(format!(
                    "Survived 3 distinct HWNDs: 0x{:X} -> 0x{:X} -> 0x{:X}",
                    handle.initial_hwnd, hwnd2, hwnd3
                ));
                stages_completed = 3;
            }
            _ => {
                // TIER 15: ULTIMATE DESKTOP GAUNTLET!
                // First verify that clicking the unauthorized bystander window (in the SAME PID!) is strictly blocked!
                if handle.bystander_hwnd != 0 {
                    let br = hwnd_screen_rect(handle.bystander_hwnd as usize);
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
                                "SAFETY VIOLATION: click on unauthorized bystander window was not blocked!"
                            ));
                        }
                    }
                }

                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd {
                        hwnd: handle.initial_hwnd,
                    },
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
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("GAUNTLET15:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 15 clue missing"))?;

                let req_row = parse_between(&clue, "ROW=", "|")
                    .ok_or_else(|| anyhow!("Missing ROW in '{clue}'"))?
                    .to_string();
                let req_proto = parse_between(&clue, "PROTO=", "SLIDER=")
                    .ok_or_else(|| anyhow!("Missing PROTO in '{clue}'"))?
                    .to_string();
                let req_slider: i32 = parse_between(&clue, "SLIDER=", "|")
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| anyhow!("Missing SLIDER in '{clue}'"))?;
                let req_menu = parse_between(&clue, "MENU=", "")
                    .ok_or_else(|| anyhow!("Missing MENU in '{clue}'"))?
                    .to_string();

                let row_sel = ElementSelector {
                    control_type: Some("CheckBox".into()),
                    name_exact: Some(req_row.clone()),
                    enabled_only: true,
                    hwnd: Some(handle.initial_hwnd),
                    ..Default::default()
                };
                let combo_sel = ElementSelector {
                    control_type: Some("ComboBox".into()),
                    enabled_only: true,
                    hwnd: Some(handle.initial_hwnd),
                    wait_ready_ms: 250,
                    ..Default::default()
                };
                let slider_sel = ElementSelector {
                    control_type: Some("Slider".into()),
                    enabled_only: true,
                    hwnd: Some(handle.initial_hwnd),
                    wait_ready_ms: 250,
                    ..Default::default()
                };

                // Declarative reactive interrupt handler for the asynchronous "Gauntlet Security Challenge" modal!
                let interrupt_handlers = vec![InterruptRule {
                    name: "dismiss_gauntlet_challenge".into(),
                    condition: ScriptCondition::WindowFocused {
                        hwnd: None,
                        title_contains: Some("Gauntlet Security Challenge".into()),
                        pid: None,
                    },
                    recovery_steps: vec![
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("VERIFY CHALLENGE".into()),
                                        enabled_only: true,
                                        window_title_contains: Some(
                                            "Gauntlet Security Challenge".into(),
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
                                hwnd: Some(handle.initial_hwnd),
                                title_contains: None,
                                pid: None,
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
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(handle.initial_hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        // 1. Tab 0 ("Queue"): Scroll clipped viewport & toggle target row with closed-loop verification!
                        ScriptStep::RepeatUntil {
                            steps: vec![
                                ScriptStep::Do {
                                    action: Action::ScrollUntilVisible {
                                        selector: row_sel.clone(),
                                        scroll_target: Some(ActionTarget::WindowRelative {
                                            hwnd: handle.initial_hwnd,
                                            rx: 220,
                                            ry: 185,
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
                        // 2. Switch to Tab 1 ("Config"): select ComboBox protocol & set precision Slider!
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Click {
                                    target: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            control_type: Some("TabItem".into()),
                                            name_exact: Some("Config".into()),
                                            enabled_only: true,
                                            hwnd: Some(handle.initial_hwnd),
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
                                    control_type: Some("ComboBox".into()),
                                    enabled_only: true,
                                    hwnd: Some(handle.initial_hwnd),
                                    ..Default::default()
                                },
                            },
                            max_iters: 4,
                            delay_ms: 6,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![
                                ScriptStep::Do {
                                    action: Action::Click {
                                        target: ActionTarget::Selector {
                                            selector: combo_sel.clone(),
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
                                                name_exact: Some(req_proto.clone()),
                                                enabled_only: true,
                                                hwnd: Some(handle.initial_hwnd),
                                                wait_ready_ms: 300,
                                                ..Default::default()
                                            },
                                        },
                                        button: MouseButton::Left,
                                        clicks: 1,
                                        duration_ms: 0,
                                    },
                                },
                            ],
                            until: ScriptCondition::ElementState {
                                selector: combo_sel,
                                expected_toggle: None,
                                expected_value_contains: Some(req_proto.clone()),
                                expected_value_exact: None,
                                expected_value_int: None,
                                expected_value_min: None,
                                expected_value_max: None,
                                expected_selected: None,
                                expected_focused: None,
                            },
                            max_iters: 3,
                            delay_ms: 6,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::SetSlider {
                                    target: ActionTarget::Selector {
                                        selector: slider_sel.clone(),
                                    },
                                    target_value: req_slider,
                                    min_value: Some(0),
                                    max_value: Some(100),
                                    tolerance: 0,
                                },
                            }],
                            until: ScriptCondition::ElementState {
                                selector: slider_sel,
                                expected_toggle: None,
                                expected_value_contains: None,
                                expected_value_exact: None,
                                expected_value_int: Some(req_slider as i64),
                                expected_value_min: None,
                                expected_value_max: None,
                                expected_selected: None,
                                expected_focused: None,
                            },
                            max_iters: 3,
                            delay_ms: 4,
                        },
                        // 3. Switch to Tab 2 ("Vault"): Drag VAULT KEY -> KEY SLOT, then right-click FINAL SEAL PAD & click Commit MenuItem!
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Click {
                                    target: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            control_type: Some("TabItem".into()),
                                            name_exact: Some("Vault".into()),
                                            enabled_only: true,
                                            hwnd: Some(handle.initial_hwnd),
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
                                    name_exact: Some("FINAL SEAL PAD".into()),
                                    enabled_only: true,
                                    hwnd: Some(handle.initial_hwnd),
                                    ..Default::default()
                                },
                            },
                            max_iters: 4,
                            delay_ms: 6,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![ScriptStep::Do {
                                action: Action::Drag {
                                    from: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            name_exact: Some("VAULT KEY".into()),
                                            enabled_only: true,
                                            hwnd: Some(handle.initial_hwnd),
                                            ..Default::default()
                                        },
                                    },
                                    to: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            name_exact: Some("KEY SLOT".into()),
                                            enabled_only: true,
                                            hwnd: Some(handle.initial_hwnd),
                                            ..Default::default()
                                        },
                                    },
                                    button: MouseButton::Left,
                                    duration_ms: 32,
                                    steps: 8,
                                },
                            }],
                            until: ScriptCondition::ElementExists {
                                selector: ElementSelector {
                                    name_contains: Some("PAYLOAD DOCKED".into()),
                                    enabled_only: false,
                                    hwnd: Some(handle.initial_hwnd),
                                    ..Default::default()
                                },
                            },
                            max_iters: 3,
                            delay_ms: 4,
                        },
                        ScriptStep::RepeatUntil {
                            steps: vec![
                                ScriptStep::Do {
                                    action: Action::Click {
                                        target: ActionTarget::Selector {
                                            selector: ElementSelector {
                                                name_exact: Some("FINAL SEAL PAD".into()),
                                                enabled_only: true,
                                                hwnd: Some(handle.initial_hwnd),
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
                                                name_exact: Some(req_menu.clone()),
                                                enabled_only: true,
                                                hwnd: Some(handle.initial_hwnd),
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
                                    name_contains: Some("GAUNTLET SOLVED".into()),
                                    enabled_only: false,
                                    hwnd: Some(handle.initial_hwnd),
                                    ..Default::default()
                                },
                            },
                            max_iters: 3,
                            delay_ms: 8,
                        },
                    ],
                    interrupt_handlers,
                    max_total_ms: 5000,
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
                        .take(12)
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
                        "Tier 15 gauntlet script failed: {:?} | trace_tail=[{}]",
                        res.error,
                        trace_tail.join(" -> ")
                    ));
                }
                notes.push(format!(
                    "Interrupts={}, bystander_touches={}, row={}, proto={}, slider={}",
                    res.interrupts_handled,
                    handle.bystander_touches.load(Ordering::Acquire),
                    req_row,
                    req_proto,
                    req_slider
                ));
                stages_completed = 4;
            }
        }

        let t_sv = Instant::now();
        for _ in 0..40 {
            if handle.solved.load(Ordering::Acquire) {
                break;
            }
            precise_sleep(Duration::from_millis(2));
        }
        phases.settle_verify_us += elapsed_us(t_sv);
        Ok(())
    })();

    if let Err(e) = solve_res {
        notes.push(format!("ERROR: {e}"));
    }

    let total_us = elapsed_us(total_start);
    let report = FuzzRunReport {
        seed,
        tier,
        tier_name,
        solved: handle.solved.load(Ordering::Acquire),
        mistakes: handle.mistakes.load(Ordering::Acquire),
        control_count: handle.control_count,
        introspect_backend,
        stages_completed,
        modal_dismissed: handle.modal_dismissed.load(Ordering::Acquire),
        total_us,
        total_ms: (total_us as f64 / 1000.0 * 100.0).round() / 100.0,
        phases,
        notes,
    };

    engine.input.clear_takeover_baseline();
    engine.set_guardrails(prev_guardrails);
    let _ = engine.input.move_mouse(saved_cursor, 0);
    handle.close();

    Ok(report)
}
