use crate::dpi::{init_dpi_awareness, precise_sleep};
use crate::engine::CubitEngine;
use crate::introspect::windows::{focus_window_hwnd, get_cursor_state};
use crate::script::{ScriptCondition, ScriptRequest, ScriptStep};
use crate::types::{
    Action, ActionTarget, AxFormat, ElementSelector, GuardrailsConfig, IntrospectMode,
    MouseButton, ObserveOptions, ObserveTarget, Point, Rect, elapsed_us,
};
use anyhow::{Result, anyhow};
use crossbeam_channel::bounded;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{BOOL, COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_TRANSITIONS_FORCEDISABLED, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, COLOR_WINDOW, ClientToScreen, CreateFontW, CreateSolidBrush, DeleteObject,
    EndPaint, FW_BOLD, FillRect, GetSysColorBrush, InvalidateRect, PAINTSTRUCT, SelectObject,
    SetBkMode, SetTextColor, TRANSPARENT, TextOutW, UpdateWindow,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetKeyState, VK_CONTROL, VK_MENU,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, CreateWindowExW,
    DefWindowProcW, DestroyWindow, DispatchMessageW, ES_AUTOHSCROLL, GetClientRect, GetMessageW,
    GetWindowTextW, HMENU, MSG, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassW, SW_SHOW,
    SendMessageW, SetForegroundWindow, SetTimer, SetWindowTextW, ShowWindow, TranslateMessage,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_PAINT, WM_SYSKEYDOWN, WM_TIMER, WM_USER, WNDCLASSW, WS_BORDER, WS_CHILD, WS_DISABLED,
    WS_EX_TOPMOST, WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE,
};
use windows::core::{PCWSTR, w};

const WM_FUZZ_CLOSE: u32 = WM_USER + 77;
const WM_FUZZ_SPAWN_MODAL: u32 = WM_USER + 78;
const WM_FUZZ_PAINT_KICK: u32 = WM_USER + 79;

/// Deterministic SplitMix64 PRNG so every fuzz seed generates an exact reproducible chaotic UI.
#[derive(Debug, Clone)]
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15),
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }

    fn pick_pin(&mut self, len: usize) -> String {
        const ALPH: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = (self.next_u64() as usize) % ALPH.len();
            s.push(ALPH[idx] as char);
        }
        s
    }

    fn pick_digits(&mut self, len: usize) -> String {
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let d = (self.next_u64() % 10) as u8;
            s.push((b'0' + d) as char);
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzPhaseTimings {
    pub introspect_us: u64,
    pub capture_us: u64,
    pub ocr_us: u64,
    pub pixel_probe_us: u64,
    pub input_script_us: u64,
    pub modal_recovery_us: u64,
    pub settle_verify_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzRunReport {
    pub seed: u64,
    pub tier: u8,
    pub tier_name: String,
    pub solved: bool,
    pub mistakes: u32,
    pub control_count: usize,
    pub introspect_backend: String,
    pub stages_completed: u32,
    pub modal_dismissed: bool,
    pub total_us: u64,
    pub total_ms: f64,
    pub phases: FuzzPhaseTimings,
    pub notes: Vec<String>,
}

// ============================================================================
// Internal Puzzle State (STRICTLY PRIVATE to the Win32 sandbox window!)
// ============================================================================

#[derive(Clone)]
struct CanvasTile {
    label: String,
    rect_client: Rect,
    color_bgr: u32,
    clicked: bool,
}

#[derive(Clone)]
struct ModalSpec {
    title: String,
    safe_btn_label: String,
    trap_btn_label: String,
    safe_btn_id: usize,
    trap_btn_id: usize,
}

struct PuzzleRuntime {
    tier: u8,
    modal_hwnd: usize,
    status_hwnd: usize,
    clue_hwnd: usize,
    edit_hwnd: usize,
    commit_hwnd: usize,
    gate_hwnds: Vec<(usize, String)>, // (hwnd, name)
    decoy_hwnds: Vec<usize>,
    /// Secret puzzle requirements (never exposed directly to solver!)
    required_gates: Vec<String>,
    secret_pin: String,
    /// Color swatch in client coords + required chord (0=Red/Ctrl+1, 1=Green/Ctrl+2, 2=Blue/Ctrl+3)
    swatch_client: Option<Rect>,
    swatch_choice: u8,
    /// Dynamic stage machine
    stage: u32,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    modal_dismissed: Arc<AtomicBool>,
    modal_spec: Option<ModalSpec>,
    /// Canvas-only tiles (Tier 4 & Tier 5)
    canvas_tiles: Vec<CanvasTile>,
    canvas_order: Vec<String>,
    canvas_progress: usize,
    canvas_pin_rect: Option<Rect>,
    rng: Rng,
}

static SANDBOX_MAP: Mutex<Option<HashMap<usize, PuzzleRuntime>>> = Mutex::new(None);
static MODAL_OWNER_MAP: Mutex<Option<HashMap<usize, usize>>> = Mutex::new(None);

fn with_sandbox<F, R>(main_hwnd: usize, f: F) -> Option<R>
where
    F: FnOnce(&mut PuzzleRuntime) -> R,
{
    let mut guard = SANDBOX_MAP.lock();
    let map = guard.get_or_insert_with(HashMap::new);
    map.get_mut(&main_hwnd).map(f)
}

/// Live handle to a spawned chaotic Win32 Fuzz UI puzzle window.
pub struct FuzzSandboxHandle {
    pub hwnd: u64,
    pub tier: u8,
    pub seed: u64,
    pub control_count: usize,
    pub solved: Arc<AtomicBool>,
    pub mistakes: Arc<AtomicU32>,
    pub modal_dismissed: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl FuzzSandboxHandle {
    pub fn spawn(seed: u64, tier: u8) -> Result<Self> {
        init_dpi_awareness();
        let tier = tier.clamp(1, 5);
        let solved = Arc::new(AtomicBool::new(false));
        let mistakes = Arc::new(AtomicU32::new(0));
        let modal_dismissed = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));

        let (tx, rx) = bounded::<Result<(u64, usize)>>(1);
        let s = Arc::clone(&solved);
        let m = Arc::clone(&mistakes);
        let md = Arc::clone(&modal_dismissed);
        let cl = Arc::clone(&closed);

        let handle = thread::Builder::new()
            .name(format!("cubit-fuzz-t{tier}-s{seed}"))
            .spawn(move || {
                sandbox_thread_main(seed, tier, s, m, md, cl, tx);
            })?;

        let (hwnd, control_count) = rx
            .recv_timeout(Duration::from_secs(4))
            .map_err(|_| anyhow!("Timed out waiting for fuzz sandbox window"))??;

        Ok(Self {
            hwnd,
            tier,
            seed,
            control_count,
            solved,
            mistakes,
            modal_dismissed,
            closed,
            join_handle: Some(handle),
        })
    }

    pub fn close(mut self) {
        self.close_inner();
    }

    fn close_inner(&mut self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = PostMessageW(
                    HWND(self.hwnd as *mut c_void),
                    WM_FUZZ_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for FuzzSandboxHandle {
    fn drop(&mut self) {
        self.close_inner();
    }
}

fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_ctrl_text(hwnd: usize) -> String {
    if hwnd == 0 {
        return String::new();
    }
    let mut buf = [0u16; 256];
    let n = unsafe { GetWindowTextW(HWND(hwnd as *mut c_void), &mut buf) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

fn is_checked(hwnd: usize) -> bool {
    if hwnd == 0 {
        return false;
    }
    let res = unsafe { SendMessageW(HWND(hwnd as *mut c_void), BM_GETCHECK, WPARAM(0), LPARAM(0)) };
    res.0 == 1
}

fn sandbox_thread_main(
    seed: u64,
    tier: u8,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    modal_dismissed: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    ready_tx: crossbeam_channel::Sender<Result<(u64, usize)>>,
) {
    unsafe {
        let hinst = match GetModuleHandleW(None) {
            Ok(h) => h,
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow!("GetModuleHandleW: {e}")));
                return;
            }
        };

        let main_class = w!("CubitFuzzSandboxMainClass");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(main_wnd_proc),
            hInstance: hinst.into(),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: main_class,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let modal_class = w!("CubitFuzzSandboxModalClass");
        let mwc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(modal_wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: modal_class,
            ..Default::default()
        };
        let _ = RegisterClassW(&mwc);

        let (win_w, win_h) = match tier {
            1 => (760, 460),
            2 => (780, 500),
            3 => (940, 660),
            4 => (740, 480),
            _ => (940, 680),
        };

        let title_w = wide_str(&format!("Cubit Fuzz Sandbox T{tier} Seed={seed}"));
        let hwnd = match CreateWindowExW(
            WS_EX_TOPMOST,
            main_class,
            PCWSTR(title_w.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            80,
            60,
            win_w,
            win_h,
            None,
            None,
            hinst,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow!("CreateWindowExW: {e}")));
                return;
            }
        };

        let mut rng = Rng::new(seed ^ ((tier as u64) << 40));
        let main_raw = hwnd.0 as usize;

        let mut runtime = PuzzleRuntime {
            tier,
            modal_hwnd: 0,
            status_hwnd: 0,
            clue_hwnd: 0,
            edit_hwnd: 0,
            commit_hwnd: 0,
            gate_hwnds: Vec::new(),
            decoy_hwnds: Vec::new(),
            required_gates: Vec::new(),
            secret_pin: String::new(),
            swatch_client: None,
            swatch_choice: (rng.next_u64() % 3) as u8,
            stage: 1,
            solved,
            mistakes,
            modal_dismissed,
            modal_spec: None,
            canvas_tiles: Vec::new(),
            canvas_order: Vec::new(),
            canvas_progress: 0,
            canvas_pin_rect: None,
            rng: rng.clone(),
        };

        let mut ctrl_count = 0usize;
        let create_ctrl = |class: PCWSTR,
                           text: &str,
                           style: u32,
                           x: i32,
                           y: i32,
                           w: i32,
                           h: i32,
                           id: usize|
         -> usize {
            let tw = wide_str(text);
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                PCWSTR(tw.as_ptr()),
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | style),
                x,
                y,
                w,
                h,
                hwnd,
                HMENU(id as *mut c_void),
                hinst,
                None,
            )
            .map(|h| h.0 as usize)
            .unwrap_or(0)
        };

        match tier {
            1 | 2 | 3 | 5 => {
                // Build gates (5 candidate gates, pick 2-3 required)
                let gate_names = ["Gate-Alpha", "Gate-Beta", "Gate-Gamma", "Gate-Delta", "Gate-Omega"];
                let mut chosen_idx = [0usize, 1, 2, 3, 4];
                rng.shuffle(&mut chosen_idx);
                let req_count = if tier == 1 { 2 } else { 3 };
                for &idx in &chosen_idx[..req_count] {
                    runtime.required_gates.push(gate_names[idx].to_string());
                }
                runtime.secret_pin = if tier == 5 {
                    rng.pick_digits(4)
                } else {
                    rng.pick_pin(5)
                };

                let clue_text = match tier {
                    1 => format!(
                        "CLUE: CHECK [{}] PIN={} THEN CLICK COMMIT",
                        runtime.required_gates.join(","),
                        runtime.secret_pin
                    ),
                    2 => format!(
                        "STAGE 1: READ SWATCH COLOR -> SEND CHORD (RED=Ctrl+1 GREEN=Ctrl+2 BLUE=Ctrl+3) | STAGE 2: CHECK [{}] PIN={} COMMIT",
                        runtime.required_gates.join(","),
                        runtime.secret_pin
                    ),
                    3 => format!(
                        "CLUE: CHECK [{}] PIN={} CLICK UNLOCK -> HANDLE MODAL -> COMMIT",
                        runtime.required_gates.join(","),
                        runtime.secret_pin
                    ),
                    _ => format!(
                        "GAUNTLET: SWATCH CHORD -> DISMISS MODAL -> CHECK [{}] + OCR PIN FROM CANVAS -> UNLOCK VAULT",
                        runtime.required_gates.join(",")
                    ),
                };

                runtime.clue_hwnd = create_ctrl(w!("STATIC"), &clue_text, 0, 16, 10, win_w - 48, 28, 2001);
                runtime.status_hwnd = create_ctrl(w!("STATIC"), "STATUS: STAGE 1 LOCKED", 0, 16, 40, win_w - 48, 24, 2002);
                ctrl_count += 2;

                // Create a grid of candidate slots and shuffle them chaotically!
                let cols = if tier >= 3 { 6 } else { 4 };
                let rows = if tier >= 3 { 14 } else { 6 };
                let mut slots: Vec<(i32, i32)> = Vec::new();
                let start_y = if tier == 2 || tier == 5 { 116 } else { 76 };
                let cell_w = (win_w - 48) / cols;
                let cell_h = if tier >= 3 { 30 } else { 44 };
                for r in 0..rows {
                    for c in 0..cols {
                        slots.push((16 + c * cell_w, start_y + r * cell_h));
                    }
                }
                rng.shuffle(&mut slots);
                let mut slot_iter = slots.into_iter();
                let mut next_slot = || slot_iter.next().unwrap_or((16, start_y));

                // Real gates
                for (gi, gname) in gate_names.iter().enumerate() {
                    let (x, y) = next_slot();
                    let h = create_ctrl(
                        w!("BUTTON"),
                        gname,
                        WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
                        x,
                        y,
                        (cell_w - 8).min(130),
                        24,
                        3000 + gi,
                    );
                    runtime.gate_hwnds.push((h, (*gname).to_string()));
                    ctrl_count += 1;
                }

                // Real Vault Edit box + label
                let (ex, ey) = next_slot();
                runtime.edit_hwnd = create_ctrl(
                    w!("EDIT"),
                    "",
                    WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    ex,
                    ey,
                    (cell_w - 8).min(140),
                    24,
                    4001,
                );
                ctrl_count += 1;

                // Real Commit / Unlock button
                let (cx, cy) = next_slot();
                let commit_label = if tier == 5 { "UNLOCK VAULT" } else { "COMMIT" };
                runtime.commit_hwnd = create_ctrl(
                    w!("BUTTON"),
                    commit_label,
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    cx,
                    cy,
                    (cell_w - 8).min(130),
                    26,
                    5001,
                );
                ctrl_count += 1;

                // Stage 1 trigger button for Tier 3
                if tier == 3 {
                    let (ux, uy) = next_slot();
                    let h = create_ctrl(
                        w!("BUTTON"),
                        "STAGE1 UNLOCK",
                        WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                        ux,
                        uy,
                        (cell_w - 8).min(130),
                        26,
                        5002,
                    );
                    runtime.decoy_hwnds.push(h);
                    ctrl_count += 1;
                }

                // Color swatch for Tier 2 & Tier 5
                if tier == 2 || tier == 5 {
                    runtime.swatch_client = Some(Rect::new(16, 70, 120, 36));
                }

                // Canvas OCR PIN panel for Tier 5
                if tier == 5 {
                    runtime.canvas_pin_rect = Some(Rect::new(160, 66, 360, 44));
                }

                // Modal interrupt spec for Tier 3 & Tier 5
                if tier == 3 || tier == 5 {
                    let tok = rng.pick_pin(3);
                    runtime.modal_spec = Some(ModalSpec {
                        title: format!("Security Interrupt #{tok}"),
                        safe_btn_label: format!("ALLOW {tok}"),
                        trap_btn_label: "RESET PUZZLE".to_string(),
                        safe_btn_id: 7001,
                        trap_btn_id: 7002,
                    });
                }

                // Spawn chaotic distractors & disabled traps!
                let decoy_target = match tier {
                    1 => 14,
                    2 => 14,
                    3 => 72,
                    5 => 68,
                    _ => 0,
                };
                drop(next_slot);
                for d in 0..decoy_target {
                    let Some((dx, dy)) = slot_iter.next() else {
                        break;
                    };
                    let disabled = if d % 3 == 0 { WS_DISABLED.0 } else { 0 };
                    let h = match d % 4 {
                        0 => create_ctrl(
                            w!("BUTTON"),
                            &format!("Trap-{d}"),
                            BS_PUSHBUTTON as u32 | disabled,
                            dx,
                            dy,
                            (cell_w - 8).min(120),
                            24,
                            6000 + d,
                        ),
                        1 => create_ctrl(
                            w!("BUTTON"),
                            &format!("NoiseChk-{d}"),
                            BS_AUTOCHECKBOX as u32 | disabled,
                            dx,
                            dy,
                            (cell_w - 8).min(120),
                            24,
                            6200 + d,
                        ),
                        2 => create_ctrl(
                            w!("STATIC"),
                            &format!("DecoyLbl-{d}"),
                            0,
                            dx,
                            dy,
                            (cell_w - 8).min(120),
                            22,
                            6400 + d,
                        ),
                        _ => create_ctrl(
                            w!("EDIT"),
                            &format!("decoy{d}"),
                            WS_BORDER.0 | disabled,
                            dx,
                            dy,
                            (cell_w - 8).min(120),
                            24,
                            6600 + d,
                        ),
                    };
                    runtime.decoy_hwnds.push(h);
                    ctrl_count += 1;
                }
            }
            4 => {
                // PURE OWNER-DRAWN CANVAS WINDOW: ZERO child HWNDs, ZERO UIA buttons!
                let mut words = [
                    "NOVA", "APEX", "ZETA", "KILO", "ECHO", "FLUX", "VORTEX", "PULSE",
                ];
                rng.shuffle(&mut words);
                runtime.canvas_order = words[..3].iter().map(|s| (*s).to_string()).collect();

                let mut positions = [
                    (30, 110),
                    (200, 110),
                    (370, 110),
                    (540, 110),
                    (30, 230),
                    (200, 230),
                    (370, 230),
                    (540, 230),
                ];
                rng.shuffle(&mut positions);

                let palette = [
                    0x00A05020u32,
                    0x00904060,
                    0x00406090,
                    0x00507040,
                    0x00805030,
                    0x00604080,
                    0x00306070,
                    0x00705050,
                ];
                for (i, w_label) in words.iter().enumerate() {
                    let (px, py) = positions[i];
                    runtime.canvas_tiles.push(CanvasTile {
                        label: (*w_label).to_string(),
                        rect_client: Rect::new(px, py, 145, 76),
                        color_bgr: palette[i % palette.len()],
                        clicked: false,
                    });
                }
            }
            _ => {}
        }

        runtime.rng = rng;

        {
            let mut guard = SANDBOX_MAP.lock();
            guard.get_or_insert_with(HashMap::new).insert(main_raw, runtime);
        }

        // Disable Windows 11 150ms open fade-in animation so DXGI sees opaque pixels on frame 1!
        let disable_anim = BOOL(1);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TRANSITIONS_FORCEDISABLED,
            &disable_anim as *const _ as *const c_void,
            std::mem::size_of::<BOOL>() as u32,
        );
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = PostMessageW(hwnd, WM_FUZZ_PAINT_KICK, WPARAM(0), LPARAM(0));
        // Hard 5-second self-destruct watchdog timer so no fuzz window can EVER linger on screen!
        let _ = SetTimer(hwnd, 999, 5000, None);

        let _ = ready_tx.send(Ok((main_raw as u64, ctrl_count)));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        closed.store(true, Ordering::Release);
        if let Some(map) = SANDBOX_MAP.lock().as_mut() {
            map.remove(&main_raw);
        }
    }
}

fn plan_shuffle_moves(rt: &mut PuzzleRuntime) -> Vec<(usize, i32, i32, i32, i32)> {
    let cols = if rt.tier >= 3 { 6 } else { 4 };
    let rows = if rt.tier >= 3 { 14 } else { 5 };
    let win_w = if rt.tier >= 3 { 940 } else { 780 };
    let start_y = 118;
    let cell_w = (win_w - 48) / cols;
    let cell_h = if rt.tier >= 3 { 30 } else { 44 };
    let mut slots = Vec::new();
    for r in 0..rows {
        for c in 0..cols {
            slots.push((16 + c * cell_w, start_y + r * cell_h));
        }
    }
    rt.rng.shuffle(&mut slots);
    let mut idx = 0usize;
    let mut moves = Vec::new();
    let mut push_move = |h: usize, w: i32, ht: i32| {
        if h == 0 || idx >= slots.len() {
            return;
        }
        let (x, y) = slots[idx];
        idx += 1;
        moves.push((h, x, y, w, ht));
    };

    for (h, _) in &rt.gate_hwnds {
        push_move(*h, (cell_w - 8).min(130), 24);
    }
    push_move(rt.edit_hwnd, (cell_w - 8).min(140), 24);
    push_move(rt.commit_hwnd, (cell_w - 8).min(130), 26);
    for &h in &rt.decoy_hwnds {
        push_move(h, (cell_w - 8).min(120), 24);
    }
    moves
}

fn apply_shuffle_moves(moves: &[(usize, i32, i32, i32, i32)]) {
    for &(h, x, y, w, ht) in moves {
        unsafe {
            let _ = MoveWindow(HWND(h as *mut c_void), x, y, w, ht, true);
        }
    }
}

unsafe fn spawn_modal_for(main_hwnd: HWND, spec: &ModalSpec) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let title_w = wide_str(&spec.title);
    let Ok(mhwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitFuzzSandboxModalClass"),
            PCWSTR(title_w.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            260,
            220,
            380,
            180,
            main_hwnd,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };

    let msg_w = wide_str("MODAL INTERRUPT: CLICK ALLOW TO CONTINUE");
    let _ = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            PCWSTR(msg_w.as_ptr()),
            WS_CHILD | WS_VISIBLE,
            16,
            16,
            340,
            28,
            mhwnd,
            HMENU(7000 as *mut c_void),
            hinst,
            None,
        )
    };
    let trap_w = wide_str(&spec.trap_btn_label);
    let _ = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            PCWSTR(trap_w.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
            20,
            72,
            145,
            38,
            mhwnd,
            HMENU(spec.trap_btn_id as *mut c_void),
            hinst,
            None,
        )
    };
    let safe_w = wide_str(&spec.safe_btn_label);
    let _ = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            PCWSTR(safe_w.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
            190,
            72,
            155,
            38,
            mhwnd,
            HMENU(spec.safe_btn_id as *mut c_void),
            hinst,
            None,
        )
    };

    {
        let mut guard = MODAL_OWNER_MAP.lock();
        guard
            .get_or_insert_with(HashMap::new)
            .insert(mhwnd.0 as usize, main_hwnd.0 as usize);
    }

    unsafe {
        let _ = ShowWindow(mhwnd, SW_SHOW);
        let _ = SetForegroundWindow(mhwnd);
        let _ = UpdateWindow(mhwnd);
    }
    mhwnd.0 as usize
}

/// Evaluates commit state purely under lock; returns UI updates to apply AFTER lock release.
fn evaluate_puzzle_commit(rt: &mut PuzzleRuntime) -> (usize, String, Option<usize>, bool) {
    if (rt.tier == 2 || rt.tier == 3 || rt.tier == 5) && rt.stage < 2 {
        rt.mistakes.fetch_add(1, Ordering::AcqRel);
        return (rt.status_hwnd, "STATUS: ERR STAGE 1 NOT UNLOCKED YET".into(), None, false);
    }

    let mut checked_list = Vec::new();
    let gates_ok = rt.gate_hwnds.iter().all(|(gh, gname)| {
        let req = rt.required_gates.contains(gname);
        let chk = is_checked(*gh);
        if chk {
            checked_list.push(gname.clone());
        }
        chk == req
    });
    let entered_pin = read_ctrl_text(rt.edit_hwnd).trim().to_string();
    let pin_ok = entered_pin.eq_ignore_ascii_case(&rt.secret_pin);

    if gates_ok && pin_ok {
        rt.solved.store(true, Ordering::Release);
        (rt.status_hwnd, "STATUS: PUZZLE SOLVED!".into(), Some(rt.commit_hwnd), true)
    } else {
        rt.mistakes.fetch_add(1, Ordering::AcqRel);
        (
            rt.status_hwnd,
            format!(
                "STATUS: MISMATCH gates_ok={gates_ok} checked={:?} req={:?} pin_ok={pin_ok} got='{entered_pin}'",
                checked_list, rt.required_gates
            ),
            None,
            false,
        )
    }
}

unsafe extern "system" fn modal_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match msg {
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let notify = (wparam.0 >> 16) & 0xFFFF;
                if notify == 0 {
                    let owner = MODAL_OWNER_MAP
                        .lock()
                        .as_ref()
                        .and_then(|m| m.get(&(hwnd.0 as usize)).copied());
                    if let Some(main_raw) = owner {
                        if id == 7001 {
                            let status_h = with_sandbox(main_raw, |rt| {
                                rt.modal_dismissed.store(true, Ordering::Release);
                                rt.modal_hwnd = 0;
                                rt.stage = 2;
                                rt.status_hwnd
                            })
                            .unwrap_or(0);
                            if status_h != 0 {
                                let st = wide_str("STATUS: MODAL CLEARED - STAGE 2 READY");
                                let _ = SetWindowTextW(
                                    HWND(status_h as *mut c_void),
                                    PCWSTR(st.as_ptr()),
                                );
                            }
                            let _ = DestroyWindow(hwnd);
                            let _ = SetForegroundWindow(HWND(main_raw as *mut c_void));
                        } else if id == 7002 {
                            with_sandbox(main_raw, |rt| {
                                rt.mistakes.fetch_add(1, Ordering::AcqRel);
                            });
                        }
                    }
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                if let Some(m) = MODAL_OWNER_MAP.lock().as_mut() {
                    m.remove(&(hwnd.0 as usize));
                }
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let main_raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_FUZZ_PAINT_KICK => {
                let _ = InvalidateRect(hwnd, None, true);
                let _ = UpdateWindow(hwnd);
                LRESULT(0)
            }
            WM_FUZZ_SPAWN_MODAL => {
                let spec_opt = with_sandbox(main_raw, |rt| rt.modal_spec.clone()).flatten();
                if let Some(spec) = spec_opt {
                    let mh = spawn_modal_for(hwnd, &spec);
                    with_sandbox(main_raw, |rt| {
                        rt.modal_hwnd = mh;
                    });
                }
                LRESULT(0)
            }
            WM_KEYDOWN | WM_SYSKEYDOWN => {
                let vk = wparam.0 as u16;
                let ctrl = (GetKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0;
                let alt = (GetKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0;
                // Compute state transition & planned moves under lock, then apply ALL Win32 calls lock-free!
                let action_plan = with_sandbox(main_raw, |rt| {
                    if (rt.tier == 2 || rt.tier == 5) && rt.stage == 1 {
                        let matched = match rt.swatch_choice {
                            0 => ctrl && vk == b'1' as u16,
                            1 => ctrl && vk == b'2' as u16,
                            _ => (ctrl && vk == b'3' as u16) || (alt && vk == b'K' as u16),
                        };
                        if matched {
                            rt.stage = 2;
                            let moves = plan_shuffle_moves(rt);
                            return Some((moves, rt.status_hwnd, rt.tier == 5));
                        }
                    }
                    None
                })
                .flatten();

                if let Some((moves, status_h, spawn_modal)) = action_plan {
                    apply_shuffle_moves(&moves);
                    if status_h != 0 {
                        let st = wide_str("STATUS: STAGE 2 UNLOCKED (LAYOUT SHUFFLED)");
                        let _ = SetWindowTextW(HWND(status_h as *mut c_void), PCWSTR(st.as_ptr()));
                    }
                    let _ = InvalidateRect(hwnd, None, true);
                    let _ = UpdateWindow(hwnd);
                    if spawn_modal {
                        let _ = PostMessageW(hwnd, WM_FUZZ_SPAWN_MODAL, WPARAM(0), LPARAM(0));
                    }
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let notify = (wparam.0 >> 16) & 0xFFFF;
                if notify == 0 {
                    let mut trigger_modal = false;
                    let mut commit_ui: Option<(usize, String, Option<usize>, bool)> = None;
                    with_sandbox(main_raw, |rt| {
                        if id == 5001 {
                            commit_ui = Some(evaluate_puzzle_commit(rt));
                        } else if id == 5002 && rt.tier == 3 && rt.stage == 1 {
                            trigger_modal = true;
                        } else if (6000..6200).contains(&id) {
                            rt.mistakes.fetch_add(1, Ordering::AcqRel);
                        }
                    });
                    if let Some((status_h, msg, disable_commit, repaint)) = commit_ui {
                        if status_h != 0 {
                            let st = wide_str(&msg);
                            let _ = SetWindowTextW(HWND(status_h as *mut c_void), PCWSTR(st.as_ptr()));
                        }
                        if let Some(ch) = disable_commit {
                            let _ = EnableWindow(HWND(ch as *mut c_void), false);
                        }
                        if repaint {
                            let _ = InvalidateRect(hwnd, None, true);
                            let _ = UpdateWindow(hwnd);
                        }
                    }
                    if trigger_modal {
                        let _ = PostMessageW(hwnd, WM_FUZZ_SPAWN_MODAL, WPARAM(0), LPARAM(0));
                    }
                }
                LRESULT(0)
            }
            WM_LBUTTONDOWN => {
                let lx = (lparam.0 & 0xFFFF) as i16 as i32;
                let ly = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let needs_repaint = with_sandbox(main_raw, |rt| {
                    if rt.tier == 4 && !rt.solved.load(Ordering::Acquire) {
                        if let Some(tile_idx) = rt
                            .canvas_tiles
                            .iter()
                            .position(|t| t.rect_client.contains_point(Point::new(lx, ly)))
                        {
                            let clicked_label = rt.canvas_tiles[tile_idx].label.clone();
                            if let Some(expected) = rt.canvas_order.get(rt.canvas_progress) {
                                if clicked_label == *expected {
                                    rt.canvas_tiles[tile_idx].clicked = true;
                                    rt.canvas_tiles[tile_idx].color_bgr = 0x0030A830;
                                    rt.canvas_progress += 1;
                                    if rt.canvas_progress >= rt.canvas_order.len() {
                                        rt.solved.store(true, Ordering::Release);
                                    }
                                } else {
                                    rt.mistakes.fetch_add(1, Ordering::AcqRel);
                                }
                                return true;
                            }
                        }
                    }
                    false
                })
                .unwrap_or(false);
                if needs_repaint {
                    let _ = InvalidateRect(hwnd, None, true);
                    let _ = UpdateWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut client_rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut client_rc);
                let bg = CreateSolidBrush(COLORREF(0x00F2F2F2));
                FillRect(hdc, &client_rc, bg);
                let _ = DeleteObject(bg);

                with_sandbox(main_raw, |rt| {
                    // Paint RGB swatch for Tier 2 & 5 (exact crisp RGB!)
                    if let Some(sw) = rt.swatch_client {
                        let bgr = match rt.swatch_choice {
                            0 => 0x002020E8u32, // bright RED   (R=232,G=32,B=32)
                            1 => 0x0020D020u32, // bright GREEN (R=32,G=208,B=32)
                            _ => 0x00E83020u32, // bright BLUE  (R=32,G=48,B=232)
                        };
                        let r = RECT {
                            left: sw.x,
                            top: sw.y,
                            right: sw.right(),
                            bottom: sw.bottom(),
                        };
                        let b = CreateSolidBrush(COLORREF(bgr));
                        FillRect(hdc, &r, b);
                        let _ = DeleteObject(b);
                    }

                    // Paint OCR-only secret PIN canvas panel for Tier 5
                    if let Some(pr) = rt.canvas_pin_rect {
                        let r = RECT {
                            left: pr.x,
                            top: pr.y,
                            right: pr.right(),
                            bottom: pr.bottom(),
                        };
                        let b = CreateSolidBrush(COLORREF(0x00FFFFFF));
                        FillRect(hdc, &r, b);
                        let _ = DeleteObject(b);

                        let font = CreateFontW(
                            28,
                            0,
                            0,
                            0,
                            FW_BOLD.0 as i32,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            w!("Segoe UI"),
                        );
                        let old = SelectObject(hdc, font);
                        SetBkMode(hdc, TRANSPARENT);
                        SetTextColor(hdc, COLORREF(0x00101010));
                        let txt = wide_str(&format!("PIN {}", rt.secret_pin));
                        let _ = TextOutW(hdc, pr.x + 16, pr.y + 8, &txt[..txt.len() - 1]);
                        SelectObject(hdc, old);
                        let _ = DeleteObject(font);
                    }

                    // Paint full owner-drawn canvas puzzle for Tier 4
                    if rt.tier == 4 {
                        let hdr_font = CreateFontW(
                            28,
                            0,
                            0,
                            0,
                            FW_BOLD.0 as i32,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            w!("Segoe UI"),
                        );
                        let old = SelectObject(hdc, hdr_font);
                        SetBkMode(hdc, TRANSPARENT);
                        SetTextColor(hdc, COLORREF(0x00111111));
                        let header = format!(
                            "ORDER: {} {} {}   [{}/{}]",
                            rt.canvas_order[0],
                            rt.canvas_order[1],
                            rt.canvas_order[2],
                            rt.canvas_progress,
                            rt.canvas_order.len()
                        );
                        let hw = wide_str(&header);
                        let _ = TextOutW(hdc, 30, 26, &hw[..hw.len() - 1]);

                        for tile in &rt.canvas_tiles {
                            let tr = RECT {
                                left: tile.rect_client.x,
                                top: tile.rect_client.y,
                                right: tile.rect_client.right(),
                                bottom: tile.rect_client.bottom(),
                            };
                            let b = CreateSolidBrush(COLORREF(tile.color_bgr));
                            FillRect(hdc, &tr, b);
                            let _ = DeleteObject(b);

                            SetTextColor(hdc, COLORREF(0x00FFFFFF));
                            let lw = wide_str(&tile.label);
                            let _ = TextOutW(
                                hdc,
                                tile.rect_client.x + 22,
                                tile.rect_client.y + 24,
                                &lw[..lw.len() - 1],
                            );
                        }

                        // Status bar indicator at bottom
                        let bar_color = if rt.solved.load(Ordering::Acquire) {
                            0x0028B828u32
                        } else {
                            0x004040C8u32
                        };
                        let bar = RECT {
                            left: 30,
                            top: 340,
                            right: 685,
                            bottom: 390,
                        };
                        let bb = CreateSolidBrush(COLORREF(bar_color));
                        FillRect(hdc, &bar, bb);
                        let _ = DeleteObject(bb);

                        SelectObject(hdc, old);
                        let _ = DeleteObject(hdr_font);
                    }
                });

                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_TIMER => {
                if wparam.0 == 999 {
                    let _ = PostMessageW(hwnd, WM_FUZZ_CLOSE, WPARAM(0), LPARAM(0));
                }
                LRESULT(0)
            }
            WM_FUZZ_CLOSE | WM_CLOSE => {
                let modal_to_kill = with_sandbox(main_raw, |rt| rt.modal_hwnd).unwrap_or(0);
                if modal_to_kill != 0 {
                    let _ = DestroyWindow(HWND(modal_to_kill as *mut c_void));
                }
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

// ============================================================================
// Autonomous Real-Time Solver (ONLY uses public CubitEngine APIs!)
// ============================================================================

fn client_to_screen_pt(hwnd_raw: u64, cx: i32, cy: i32) -> Point {
    let mut pt = POINT { x: cx, y: cy };
    unsafe {
        let _ = ClientToScreen(HWND(hwnd_raw as *mut c_void), &mut pt);
    }
    Point::new(pt.x, pt.y)
}

fn parse_gates_from_clue(clue: &str) -> Vec<String> {
    let Some(start) = clue.find('[') else {
        return Vec::new();
    };
    let Some(end) = clue[start + 1..].find(']') else {
        return Vec::new();
    };
    clue[start + 1..start + 1 + end]
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_pin_from_clue(clue: &str) -> Option<String> {
    let idx = clue.find("PIN=")?;
    let rest = &clue[idx + 4..];
    let tok = rest.split_whitespace().next()?;
    Some(tok.trim().to_string())
}

/// Probes the painted RGB swatch with zero-stall accuracy: tries sub-0.1ms DXGI 1x1 probe first,
/// checking for high color saturation (`max(r,g,b) - min(r,g,b) >= 80`) so neither dark (`#111114`)
/// nor gray (`#F2F6F8`) unpainted background pixels are misread as blue, falling back to `PrintWindow`.
fn probe_swatch_reliable(engine: &CubitEngine, hwnd: u64, sw_pt: Point) -> Result<(u8, u8, u8, String)> {
    let is_saturated = |r: u8, g: u8, b: u8| -> bool {
        let mx = r.max(g).max(b);
        let mn = r.min(g).min(b);
        mx.saturating_sub(mn) >= 80
    };
    let p = engine.probe_pixel(sw_pt.x, sw_pt.y)?;
    if is_saturated(p.r, p.g, p.b) {
        return Ok((p.r, p.g, p.b, p.hex));
    }
    let _ = engine
        .capture
        .poll_change(Some(Rect::new(sw_pt.x - 4, sw_pt.y - 4, 8, 8)), 25);
    let p2 = engine.probe_pixel(sw_pt.x, sw_pt.y)?;
    if is_saturated(p2.r, p2.g, p2.b) {
        return Ok((p2.r, p2.g, p2.b, p2.hex));
    }
    if let Some(wi) = crate::introspect::windows::get_window_by_hwnd(hwnd) {
        if let Ok(pw) = engine.capture.capture_window_occluded(hwnd, wi.rect) {
            if let Some((r, g, b)) = pw.pixel_rgb(sw_pt.x, sw_pt.y) {
                return Ok((r, g, b, format!("#{:02X}{:02X}{:02X}", r, g, b)));
            }
        }
    }
    Ok((p2.r, p2.g, p2.b, p2.hex))
}

fn decode_swatch_chord(r: u8, g: u8, b: u8) -> &'static str {
    if r >= g && r >= b {
        "Ctrl+1"
    } else if g >= r && g >= b {
        "Ctrl+2"
    } else {
        "Ctrl+3"
    }
}

fn push_gate_pin_commit_steps(
    steps: &mut Vec<ScriptStep>,
    nodes: &[crate::types::AxNode],
    req_gates: &[String],
    pin: &str,
    commit_name: &str,
    sandbox_hwnd: u64,
    use_native_hybrid: bool,
) -> Result<()> {
    for g in req_gates {
        if let Some(n) = nodes.iter().find(|n| n.name == *g && n.ref_id.is_some()) {
            let ref_id = n.ref_id.clone().unwrap();
            steps.push(ScriptStep::Do {
                action: if use_native_hybrid {
                    Action::UiaToggle { ref_id }
                } else {
                    Action::Click {
                        target: ActionTarget::Ref(ref_id),
                        button: MouseButton::Left,
                        clicks: 1,
                        duration_ms: 0,
                    }
                },
            });
        }
    }
    let edit_node = nodes
        .iter()
        .find(|n| {
            n.control_type == "Edit"
                && n.is_enabled
                && n.value.as_deref().unwrap_or("").is_empty()
        })
        .ok_or_else(|| anyhow!("Target Edit control not found"))?;
    if use_native_hybrid {
        if let Some(ref_id) = &edit_node.ref_id {
            steps.push(ScriptStep::Do {
                action: Action::UiaSetValue {
                    ref_id: ref_id.clone(),
                    value: pin.to_string(),
                },
            });
        }
    } else {
        steps.push(ScriptStep::Do {
            action: Action::Click {
                target: ActionTarget::Point {
                    x: edit_node.rect.center().x,
                    y: edit_node.rect.center().y,
                },
                button: MouseButton::Left,
                clicks: 1,
                duration_ms: 0,
            },
        });
        steps.push(ScriptStep::Do {
            action: Action::KeyScript {
                steps: vec!["Ctrl+A".into(), "Backspace".into(), format!("type:{pin}")],
                verify_hwnd: Some(sandbox_hwnd),
                inter_step_ms: 0,
            },
        });
    }
    if let Some(commit) = nodes.iter().find(|n| n.name == commit_name && n.ref_id.is_some()) {
        let ref_id = commit.ref_id.clone().unwrap();
        steps.push(ScriptStep::Do {
            action: if use_native_hybrid {
                Action::UiaInvoke { ref_id }
            } else {
                Action::Click {
                    target: ActionTarget::Ref(ref_id),
                    button: MouseButton::Left,
                    clicks: 1,
                    duration_ms: 0,
                }
            },
        });
    }
    Ok(())
}

/// Spawns a chaotic seeded Fuzz UI puzzle (Tier 1..=5), locks authorization strictly to THIS
/// sandbox process so user windows are 100% protected, solves it autonomously in real time
/// using Cubit's introspection + pixel probe + OCR + scripted execution, and reports exact timings!
/// When `use_native_hybrid` is true, native semantic actions (`UiaToggle`/`UiaSetValue`/`UiaInvoke`)
/// are combined with hardware `SendInput` (for hotkeys & pure-canvas clicks) for maximum speed.
pub fn run_fuzz_puzzle(
    engine: &CubitEngine,
    seed: u64,
    tier: u8,
    introspect_mode: IntrospectMode,
    use_native_hybrid: bool,
) -> Result<FuzzRunReport> {
    let tier = tier.clamp(1, 5);
    let tier_name = match tier {
        1 => "T1:ScrambledControls",
        2 => "T2:ShiftingLayout+ColorChord",
        3 => "T3:HighDensity(80+)+ModalThief",
        4 => "T4:ZeroUiaCanvasOCR",
        _ => "T5:FullChaosGauntlet",
    }
    .to_string();

    let saved_cursor = get_cursor_state().pos;
    let prev_guardrails = engine.get_guardrails();

    // STRICT USER SAFETY: authorize ONLY our own sandbox process PID so zero user windows can ever be touched!
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_pids: vec![std::process::id()],
        restore_cursor: false,
        ..Default::default()
    });

    let sandbox = FuzzSandboxHandle::spawn(seed, tier)?;
    // Give DWM 2 frames to composite the freshly created window + canvas, and focus cleanly.
    let _ = focus_window_hwnd(sandbox.hwnd);
    precise_sleep(Duration::from_millis(40));
    let _ = engine.capture.poll_change(None, 20);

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
    let mut introspect_backend = "none".to_string();
    let mut stages_completed = 0u32;

    let solve_res: Result<()> = (|| {
        match tier {
            1 => {
                // Observe semantics (zero image needed for fast pure-semantic Tier 1 solve!)
                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs.introspect_backend.clone().unwrap_or_else(|| "uia".into());

                let nodes = &obs
                    .ax_tree
                    .as_ref()
                    .ok_or_else(|| anyhow!("No AX tree returned"))?
                    .nodes;
                let clue = nodes
                    .iter()
                    .find(|n| n.name.starts_with("CLUE:"))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Clue text not found"))?;
                let req_gates = parse_gates_from_clue(&clue);
                let pin = parse_pin_from_clue(&clue).ok_or_else(|| anyhow!("PIN missing in clue"))?;

                // Build ONE atomic interwoven script: EnsureFocus + gate toggles + Edit + Commit!
                let mut steps = vec![ScriptStep::Do {
                    action: Action::EnsureFocus {
                        hwnd: Some(sandbox.hwnd),
                        title_contains: None,
                        pid: None,
                        auto_refocus: true,
                    },
                }];
                push_gate_pin_commit_steps(
                    &mut steps,
                    nodes,
                    &req_gates,
                    &pin,
                    "COMMIT",
                    sandbox.hwnd,
                    use_native_hybrid,
                )?;

                // Strip verbose debug trace notes on solved runs so output stays crisp!
                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 1 script failed: {:?}", res.error));
                }
                stages_completed = 1;
                if !sandbox.solved.load(Ordering::Acquire) {
                    precise_sleep(Duration::from_millis(15));
                    if !sandbox.solved.load(Ordering::Acquire) {
                        if let Ok(st_obs) = engine.observe(&ObserveOptions {
                            target: ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd },
                            include_image: false,
                            include_uia: true,
                            ax_format: AxFormat::Json,
                            introspect_mode: IntrospectMode::Win32Fast,
                            auto_ocr_fallback: false,
                            ..Default::default()
                        }) {
                            if let Some(st) = st_obs
                                .ax_tree
                                .as_ref()
                                .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("STATUS:")))
                            {
                                notes.push(format!("T1 post-status: {}", st.name));
                            }
                        }
                    }
                }
            }
            2 => {
                // Stage 1: Pixel-probe the painted RGB swatch + introspect clue
                let t_in = Instant::now();
                let obs1 = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs1.introspect_backend.clone().unwrap_or_else(|| "uia".into());

                let clue = obs1
                    .ax_tree
                    .as_ref()
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("STAGE 1:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 2 clue not found"))?;
                let req_gates = parse_gates_from_clue(&clue);
                let pin = parse_pin_from_clue(&clue).ok_or_else(|| anyhow!("PIN missing"))?;

                let t_px = Instant::now();
                let sw_pt = client_to_screen_pt(sandbox.hwnd, 60, 88);
                let (sr, sg, sb, shex) = probe_swatch_reliable(engine, sandbox.hwnd, sw_pt)?;
                phases.pixel_probe_us += elapsed_us(t_px);
                let chord = decode_swatch_chord(sr, sg, sb);
                notes.push(format!("Swatch {} -> chord {}", shex, chord));

                // Click window neutral space to ensure keyboard focus on main hwnd (not child), then send chord!
                let t_sc = Instant::now();
                let neutral = client_to_screen_pt(sandbox.hwnd, 300, 85);
                let res1 = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(sandbox.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Point {
                                    x: neutral.x,
                                    y: neutral.y,
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::PressKey {
                                keys: chord.to_string(),
                                repeat: 1,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 2000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res1.ok {
                    return Err(anyhow!("Tier 2 stage 1 script failed: {:?}", res1.error));
                }
                stages_completed = 1;
                precise_sleep(Duration::from_millis(8));

                // Stage 2: Layout just SHUFFLED! Re-introspect fresh positions and solve in ONE script!
                let t_in2 = Instant::now();
                let obs2 = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in2);
                let nodes2 = &obs2.ax_tree.as_ref().unwrap().nodes;

                let mut steps = Vec::new();
                push_gate_pin_commit_steps(
                    &mut steps,
                    nodes2,
                    &req_gates,
                    &pin,
                    "COMMIT",
                    sandbox.hwnd,
                    use_native_hybrid,
                )?;

                let t_sc2 = Instant::now();
                let res2 = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc2);
                if !res2.ok {
                    return Err(anyhow!("Tier 2 stage 2 script failed: {:?}", res2.error));
                }
                stages_completed = 2;
            }
            3 => {
                // High-density 80+ controls + mid-solve focus-stealing popup modal!
                let t_in = Instant::now();
                let obs = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);
                introspect_backend = obs.introspect_backend.clone().unwrap_or_else(|| "uia".into());
                let nodes = &obs.ax_tree.as_ref().unwrap().nodes;

                let clue = nodes
                    .iter()
                    .find(|n| n.name.starts_with("CLUE:"))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 3 clue missing"))?;
                let req_gates = parse_gates_from_clue(&clue);
                let pin = parse_pin_from_clue(&clue).ok_or_else(|| anyhow!("PIN missing"))?;

                // Stage 1: ensure foreground focus cleanly, then click "STAGE1 UNLOCK" -> spawns focus-stealing modal!
                let stage1_btn = nodes
                    .iter()
                    .find(|n| n.name == "STAGE1 UNLOCK" && n.ref_id.is_some())
                    .ok_or_else(|| anyhow!("STAGE1 UNLOCK button missing"))?;
                let t_sc1 = Instant::now();
                let res_s1 = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(sandbox.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Ref(stage1_btn.ref_id.clone().unwrap()),
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 2000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc1);
                if !res_s1.ok {
                    return Err(anyhow!("Tier 3 stage 1 failed: {:?}", res_s1.error));
                }
                stages_completed = 1;

                // Detect & safely dismiss the focus-stealing popup modal using live selector + If/EnsureFocus!
                let t_mod = Instant::now();
                let mut modal_hwnd = 0u64;
                for _ in 0..80 {
                    if let Some((fg_h, _)) = crate::introspect::windows::fast_foreground_hwnd_pid() {
                        if fg_h != sandbox.hwnd {
                            let t = crate::introspect::windows::get_window_title(HWND(fg_h as *mut c_void));
                            if t.contains("Security Interrupt") {
                                modal_hwnd = fg_h;
                                break;
                            }
                        }
                    }
                    precise_sleep(Duration::from_micros(500));
                }
                if modal_hwnd == 0 {
                    return Err(anyhow!("Expected Security Interrupt modal did not appear"));
                }
                notes.push(format!("Detected focus theft by modal 0x{:X}", modal_hwnd));

                let mod_res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::If {
                            condition: ScriptCondition::WindowFocused {
                                hwnd: Some(modal_hwnd),
                                title_contains: Some("Security Interrupt".into()),
                                pid: None,
                            },
                            then_steps: vec![ScriptStep::Do {
                                action: Action::Click {
                                    target: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            control_type: Some("Button".into()),
                                            name_contains: Some("ALLOW".into()),
                                            enabled_only: true,
                                            hwnd: Some(modal_hwnd),
                                            ..Default::default()
                                        },
                                    },
                                    button: MouseButton::Left,
                                    clicks: 1,
                                    duration_ms: 0,
                                },
                            }],
                            else_steps: Vec::new(),
                        },
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(sandbox.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 2000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.modal_recovery_us += elapsed_us(t_mod);
                if !mod_res.ok {
                    return Err(anyhow!("Modal recovery script failed: {:?}", mod_res.error));
                }

                // Stage 2: Toggle required gates + enter PIN + Commit!
                let mut steps = Vec::new();
                push_gate_pin_commit_steps(
                    &mut steps,
                    nodes,
                    &req_gates,
                    &pin,
                    "COMMIT",
                    sandbox.hwnd,
                    use_native_hybrid,
                )?;

                let t_sc2 = Instant::now();
                let res2 = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc2);
                if !res2.ok {
                    return Err(anyhow!("Tier 3 stage 2 script failed: {:?}", res2.error));
                }
                stages_completed = 2;
            }
            4 => {
                // PURE OWNER-DRAWN CANVAS (ZERO UIA controls!): Solve 100% via native WinRT OCR!
                introspect_backend = "winrt_ocr_only".into();
                let t_ocr = Instant::now();
                let mut ocr = engine.ocr_target(&ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd }, false)?;
                if !ocr.text.to_ascii_uppercase().contains("ORDER") {
                    ocr = engine.ocr_target(&ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd }, true)?;
                }
                phases.ocr_us += elapsed_us(t_ocr);

                // Parse "ORDER: WORD1 WORD2 WORD3 [0/3]" from OCR lines!
                let order_line = ocr
                    .lines
                    .iter()
                    .find(|l| l.text.to_ascii_uppercase().contains("ORDER"))
                    .ok_or_else(|| anyhow!("OCR did not find ORDER line (got '{}')", ocr.text))?;
                let target_words: Vec<String> = order_line
                    .words
                    .iter()
                    .map(|w| w.text.trim_matches(|c: char| !c.is_ascii_alphabetic()).to_ascii_uppercase())
                    .filter(|w| !w.is_empty() && w != "ORDER")
                    .take(3)
                    .collect();
                if target_words.len() < 3 {
                    return Err(anyhow!("Parsed fewer than 3 target words: {:?}", target_words));
                }
                notes.push(format!("OCR decoded order {:?}", target_words));

                // Locate each target tile below the header line (y > header bottom)
                let header_bottom = order_line.rect.bottom() + 10;
                let mut steps = vec![ScriptStep::Do {
                    action: Action::EnsureFocus {
                        hwnd: Some(sandbox.hwnd),
                        title_contains: None,
                        pid: None,
                        auto_refocus: true,
                    },
                }];
                for tw in &target_words {
                    let word_rect = ocr
                        .lines
                        .iter()
                        .flat_map(|l| l.words.iter())
                        .find(|w| {
                            w.rect.y >= header_bottom
                                && w.text
                                    .trim_matches(|c: char| !c.is_ascii_alphabetic())
                                    .eq_ignore_ascii_case(tw)
                        })
                        .map(|w| w.rect)
                        .ok_or_else(|| anyhow!("OCR tile '{tw}' not found on canvas"))?;
                    steps.push(ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Point {
                                x: word_rect.center().x,
                                y: word_rect.center().y,
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    });
                }

                let t_sc = Instant::now();
                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("Tier 4 canvas click script failed: {:?}", res.error));
                }
                stages_completed = 3;
            }
            _ => {
                // TIER 5: FULL CHAOS GAUNTLET!
                // Run fast ~1.5ms win32_fast FIRST without contending against PrintWindow on the same
                // Win32 UI thread, then share ONE single capture for BOTH swatch RGB and cropped PIN OCR!
                let sw_pt = client_to_screen_pt(sandbox.hwnd, 60, 88);
                let pin_tl = client_to_screen_pt(sandbox.hwnd, 160, 66);
                let pin_rect = Rect::new(pin_tl.x, pin_tl.y, 360, 44);

                let t_in = Instant::now();
                let obs1 = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in);

                let t_px = Instant::now();
                let is_sat = |r: u8, g: u8, b: u8| r.max(g).max(b).saturating_sub(r.min(g).min(b)) >= 80;
                let band = Rect::new(sw_pt.x - 44, pin_tl.y, 520, 50);
                let mut used_frame = engine.capture.capture_rect(band).ok();
                let mut sw_rgb = used_frame
                    .as_ref()
                    .and_then(|f| f.pixel_rgb(sw_pt.x, sw_pt.y))
                    .filter(|&(r, g, b)| is_sat(r, g, b));

                if sw_rgb.is_none() {
                    if let Some(wi) = crate::introspect::windows::get_window_by_hwnd(sandbox.hwnd) {
                        if let Ok(pw) = engine.capture.capture_window_occluded(sandbox.hwnd, wi.rect) {
                            sw_rgb = pw.pixel_rgb(sw_pt.x, sw_pt.y);
                            used_frame = pw.crop(band);
                        }
                    }
                }
                phases.pixel_probe_us += elapsed_us(t_px);

                let t_ocr = Instant::now();
                let pin_ocr = match used_frame.as_ref().and_then(|f| f.crop(pin_rect)) {
                    Some(sub) => crate::introspect::ocr::recognize_frame(&sub)?,
                    None => engine.ocr_target(&ObserveTarget::Rect { rect: pin_rect }, false)?,
                };
                phases.ocr_us += elapsed_us(t_ocr);

                let (sr, sg, sb) = sw_rgb.ok_or_else(|| anyhow!("Failed to read swatch pixel"))?;
                let shex = format!("#{:02X}{:02X}{:02X}", sr, sg, sb);
                introspect_backend = obs1.introspect_backend.clone().unwrap_or_else(|| "uia".into());

                let clue = obs1
                    .ax_tree
                    .as_ref()
                    .and_then(|t| t.nodes.iter().find(|n| n.name.starts_with("GAUNTLET:")))
                    .map(|n| n.name.clone())
                    .ok_or_else(|| anyhow!("Tier 5 clue missing"))?;
                let req_gates = parse_gates_from_clue(&clue);
                let chord = decode_swatch_chord(sr, sg, sb);
                let pin: String = pin_ocr
                    .text
                    .chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect();
                if pin.len() < 4 {
                    return Err(anyhow!("Tier 5 OCR failed to read 4-digit PIN (got '{}')", pin_ocr.text));
                }
                notes.push(format!("Swatch {}->{}, Cropped-ROI OCR PIN={}", shex, chord, pin));

                // Stage 1: Focus main window + send decoded chord -> shuffles layout AND spawns modal thief!
                let t_sc1 = Instant::now();
                let neutral = client_to_screen_pt(sandbox.hwnd, 560, 85);
                let res1 = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(sandbox.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Point {
                                    x: neutral.x,
                                    y: neutral.y,
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::PressKey {
                                keys: chord.to_string(),
                                repeat: 1,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 2000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc1);
                if !res1.ok {
                    return Err(anyhow!("Tier 5 stage 1 failed: {:?}", res1.error));
                }
                stages_completed = 1;

                // Stage 2: Detect & defeat focus-stealing modal popup!
                let t_mod = Instant::now();
                let mut modal_hwnd = 0u64;
                for _ in 0..80 {
                    if let Some((fg_h, _)) = crate::introspect::windows::fast_foreground_hwnd_pid() {
                        if fg_h != sandbox.hwnd {
                            let t = crate::introspect::windows::get_window_title(HWND(fg_h as *mut c_void));
                            if t.contains("Security Interrupt") {
                                modal_hwnd = fg_h;
                                break;
                            }
                        }
                    }
                    precise_sleep(Duration::from_micros(500));
                }
                if modal_hwnd == 0 {
                    return Err(anyhow!("Tier 5 modal did not appear"));
                }
                let mod_res = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_contains: Some("ALLOW".into()),
                                        enabled_only: true,
                                        hwnd: Some(modal_hwnd),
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
                                hwnd: Some(sandbox.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                    ],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 2000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.modal_recovery_us += elapsed_us(t_mod);
                if !mod_res.ok {
                    return Err(anyhow!("Tier 5 modal recovery failed: {:?}", mod_res.error));
                }
                stages_completed = 2;

                // Stage 3: Re-introspect SHUFFLED 80+ controls, toggle gates, enter OCR PIN, UNLOCK VAULT!
                let t_in2 = Instant::now();
                let obs2 = engine.observe(&ObserveOptions {
                    target: ObserveTarget::WindowHwnd { hwnd: sandbox.hwnd },
                    include_image: false,
                    include_uia: true,
                    ax_format: AxFormat::Json,
                    introspect_mode,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                phases.introspect_us += elapsed_us(t_in2);
                let nodes2 = &obs2.ax_tree.as_ref().unwrap().nodes;

                let mut steps = Vec::new();
                push_gate_pin_commit_steps(
                    &mut steps,
                    nodes2,
                    &req_gates,
                    &pin,
                    "UNLOCK VAULT",
                    sandbox.hwnd,
                    use_native_hybrid,
                )?;

                let t_sc2 = Instant::now();
                let res2 = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc2);
                if !res2.ok {
                    return Err(anyhow!("Tier 5 final script failed: {:?}", res2.error));
                }
                stages_completed = 3;
            }
        }

        // Wait up to 80ms for final Win32 message dispatch to flip `solved`.
        let t_sv = Instant::now();
        for _ in 0..40 {
            if sandbox.solved.load(Ordering::Acquire) {
                break;
            }
            precise_sleep(Duration::from_millis(2));
        }
        phases.settle_verify_us = elapsed_us(t_sv);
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
        solved: sandbox.solved.load(Ordering::Acquire),
        mistakes: sandbox.mistakes.load(Ordering::Acquire),
        control_count: sandbox.control_count,
        introspect_backend,
        stages_completed,
        modal_dismissed: sandbox.modal_dismissed.load(Ordering::Acquire),
        total_us,
        total_ms: (total_us as f64 / 1000.0 * 100.0).round() / 100.0,
        phases,
        notes,
    };

    // Always restore guardrails & user cursor cleanly!
    engine.set_guardrails(prev_guardrails);
    let _ = engine.input.move_mouse(saved_cursor, 0);
    sandbox.close();

    Ok(report)
}
