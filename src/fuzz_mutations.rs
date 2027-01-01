use crate::dpi::{init_dpi_awareness, precise_sleep};
use crate::engine::CubitEngine;
use crate::fuzz_sandbox::{FuzzPhaseTimings, FuzzRunReport};
use crate::introspect::windows::{focus_window_hwnd, get_cursor_state};
use crate::script::{InterruptRule, ScriptCondition, ScriptRequest, ScriptStep};
use crate::types::{
    Action, ActionTarget, AxFormat, ElementSelector, GuardrailsConfig, IntrospectMode,
    MouseButton, ObserveOptions, ObserveTarget, WaitCondition, elapsed_us,
};
use anyhow::{Result, anyhow};
use crossbeam_channel::bounded;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{BOOL, COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_TRANSITIONS_FORCEDISABLED, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, COLOR_WINDOW, CreateSolidBrush, DeleteObject, EndPaint, FillRect,
    GetSysColorBrush, PAINTSTRUCT, UpdateWindow,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW,
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, ES_AUTOHSCROLL,
    GetClientRect, GetMessageW, GetWindowTextW, HMENU, HWND_TOPMOST, MSG, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassW, SW_MINIMIZE, SW_SHOW, SW_SHOWNOACTIVATE, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SendMessageW, SetCursorPos, SetForegroundWindow,
    SetTimer, SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_PAINT, WM_TIMER, WM_USER, WNDCLASSW,
    WS_BORDER, WS_CHILD, WS_DISABLED, WS_EX_TOPMOST, WS_OVERLAPPEDWINDOW, WS_POPUP, WS_TABSTOP,
    WS_VISIBLE,
};
use windows::core::{PCWSTR, w};

const WM_MUT_CLOSE: u32 = WM_USER + 110;
const WM_MUT_KICK_FREEZE: u32 = WM_USER + 111;
const WM_MUT_SPAWN_POPUP: u32 = WM_USER + 112;

const TIMER_KILL: usize = 999;
const TIMER_MOVE: usize = 101;
const TIMER_ENABLE_FINALIZE: usize = 102;
const TIMER_CHAOS_MINIMIZE: usize = 103;
const TIMER_CHAOS_POPUP: usize = 104;
const TIMER_RESIZE_REFLOW: usize = 105;
const TIMER_ASYNC_REVEAL: usize = 106;

struct SplitMix {
    s: u64,
}
impl SplitMix {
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
    fn pin(&mut self, len: usize) -> String {
        const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        (0..len).map(|_| A[(self.next() as usize) % A.len()] as char).collect()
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

fn checked(h: usize) -> bool {
    if h == 0 {
        return false;
    }
    unsafe { SendMessageW(HWND(h as *mut c_void), BM_GETCHECK, WPARAM(0), LPARAM(0)).0 == 1 }
}

struct MutRuntime {
    tier: u8,
    win_x: i32,
    win_y: i32,
    vel_x: i32,
    vel_y: i32,
    moves_count: Arc<AtomicU32>,
    aux_hwnd: usize, // toast overlay (T6), async modal (T8), or unauthorized bank window (T9)
    aux_touches: Arc<AtomicU32>,
    status_hwnd: usize,
    clue_hwnd: usize,
    edit_hwnd: usize,
    commit_hwnd: usize,
    gate_hwnds: Vec<(usize, String)>,
    required_gates: Vec<String>,
    secret_pin: String,
    recreated: bool,
    reveal_tick: u32,
    did_form_reset: bool,
    win_w: i32,
    win_h: i32,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    rng: SplitMix,
}

static MUT_MAP: Mutex<Option<HashMap<usize, MutRuntime>>> = Mutex::new(None);
static AUX_OWNER: Mutex<Option<HashMap<usize, usize>>> = Mutex::new(None);

fn with_mut<F, R>(main_h: usize, f: F) -> Option<R>
where
    F: FnOnce(&mut MutRuntime) -> R,
{
    let mut g = MUT_MAP.lock();
    g.get_or_insert_with(HashMap::new).get_mut(&main_h).map(f)
}

struct MutHandle {
    hwnd: u64,
    aux_hwnd: u64,
    control_count: usize,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    moves_count: Arc<AtomicU32>,
    aux_touches: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MutHandle {
    fn spawn(seed: u64, tier: u8) -> Result<Self> {
        init_dpi_awareness();
        let solved = Arc::new(AtomicBool::new(false));
        let mistakes = Arc::new(AtomicU32::new(0));
        let moves_count = Arc::new(AtomicU32::new(0));
        let aux_touches = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let (tx, rx) = bounded::<Result<(u64, u64, usize)>>(1);

        let s = Arc::clone(&solved);
        let m = Arc::clone(&mistakes);
        let mc = Arc::clone(&moves_count);
        let at = Arc::clone(&aux_touches);
        let cl = Arc::clone(&closed);

        let join = thread::Builder::new()
            .name(format!("cubit-mut-t{tier}-s{seed}"))
            .spawn(move || mut_thread_main(seed, tier, s, m, mc, at, cl, tx))?;

        let (hwnd, aux_hwnd, control_count) = rx
            .recv_timeout(Duration::from_secs(4))
            .map_err(|_| anyhow!("Timed out spawning mutation sandbox T{tier}"))??;

        Ok(Self {
            hwnd,
            aux_hwnd,
            control_count,
            solved,
            mistakes,
            moves_count,
            aux_touches,
            closed,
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
                    HWND(self.hwnd as *mut c_void),
                    WM_MUT_CLOSE,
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

impl Drop for MutHandle {
    fn drop(&mut self) {
        self.close_inner();
    }
}

fn mut_thread_main(
    seed: u64,
    tier: u8,
    solved: Arc<AtomicBool>,
    mistakes: Arc<AtomicU32>,
    moves_count: Arc<AtomicU32>,
    aux_touches: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    ready_tx: crossbeam_channel::Sender<Result<(u64, u64, usize)>>,
) {
    unsafe {
        let Ok(hinst) = GetModuleHandleW(None) else {
            let _ = ready_tx.send(Err(anyhow!("GetModuleHandleW failed")));
            return;
        };

        let main_cls = w!("CubitMutMainClass");
        let _ = RegisterClassW(&WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(mut_main_proc),
            hInstance: hinst.into(),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: main_cls,
            ..Default::default()
        });
        let aux_cls = w!("CubitMutAuxClass");
        let _ = RegisterClassW(&WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(mut_aux_proc),
            hInstance: hinst.into(),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: aux_cls,
            ..Default::default()
        });

        let vd = crate::dpi::virtual_desktop_rect();
        let mut rng = SplitMix::new(seed ^ ((tier as u64) << 44));
        let win_w = 680;
        let win_h = 420;
        let max_start_x = (vd.x + vd.width - win_w - 8).max(vd.x);
        let start_x = (90 + (rng.next() % 80) as i32).min(max_start_x);
        let start_y = 80 + (rng.next() % 60) as i32;

        let title = wide(&format!("Cubit Mutation Sandbox T{tier} Seed={seed}"));
        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST,
            main_cls,
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            start_x,
            start_y,
            win_w,
            win_h,
            None,
            None,
            hinst,
            None,
        ) else {
            let _ = ready_tx.send(Err(anyhow!("CreateWindowExW failed")));
            return;
        };

        let main_raw = hwnd.0 as usize;
        let pin = rng.pin(5);
        let gates = ["Gate-Red", "Gate-Blue", "Gate-Gold", "Gate-Cyan"];
        let req_gates = vec![
            gates[(rng.next() as usize) % 2].to_string(),
            gates[2 + (rng.next() as usize) % 2].to_string(),
        ];

        let create_c = |cls: PCWSTR, txt: &str, style: u32, x: i32, y: i32, w: i32, h: i32, id: usize| -> usize {
            let tw = wide(txt);
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                cls,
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

        let clue = if tier == 10 {
            format!("CLUE: CHECK [{}] PIN=LOADING...", req_gates.join(","))
        } else {
            format!("CLUE: CHECK [{}] PIN={}", req_gates.join(","), pin)
        };
        let clue_hwnd = create_c(w!("STATIC"), &clue, 0, 16, 12, 620, 26, 2001);
        let status_hwnd = create_c(w!("STATIC"), "STATUS: READY", 0, 16, 42, 620, 24, 2002);

        let mut gate_hwnds = Vec::new();
        let mut ctrl_count = 2usize;
        for (i, gname) in gates.iter().enumerate() {
            let gh = create_c(
                w!("BUTTON"),
                gname,
                WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
                20 + (i as i32) * 155,
                84,
                140,
                28,
                3000 + i,
            );
            gate_hwnds.push((gh, (*gname).to_string()));
            ctrl_count += 1;
        }

        let edit_hwnd = create_c(
            w!("EDIT"),
            "",
            WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
            20,
            140,
            220,
            28,
            4001,
        );
        ctrl_count += 1;

        let commit_label = if tier == 7 { "START ASYNC JOB" } else { "COMMIT" };
        let commit_hwnd = create_c(
            w!("BUTTON"),
            commit_label,
            WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
            280,
            140,
            180,
            34,
            5001,
        );
        ctrl_count += 1;

        // Add distractor controls so selectors must be accurate
        for d in 0..16 {
            let dis = if d % 2 == 0 { WS_DISABLED.0 } else { 0 };
            let _ = create_c(
                w!("BUTTON"),
                &format!("Decoy-{d}"),
                BS_PUSHBUTTON as u32 | dis,
                20 + (d % 4) * 155,
                200 + (d / 4) * 34,
                135,
                26,
                6000 + d as usize,
            );
            ctrl_count += 1;
        }

        // Spawn auxiliary window depending on tier!
        let mut aux_hwnd = 0usize;
        if tier == 6 {
            // Floating toast overlay sitting right over the COMMIT button at startup!
            let tt = wide("System Toast Overlay");
            if let Ok(th) = CreateWindowExW(
                WS_EX_TOPMOST,
                aux_cls,
                PCWSTR(tt.as_ptr()),
                WS_POPUP | WS_BORDER | WS_VISIBLE,
                start_x + 260,
                start_y + 150,
                240,
                90,
                None,
                None,
                hinst,
                None,
            ) {
                aux_hwnd = th.0 as usize;
                let _ = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("BUTTON"),
                    w!("TOAST TRAP"),
                    WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | BS_PUSHBUTTON as u32),
                    20,
                    24,
                    190,
                    38,
                    th,
                    HMENU(8001 as *mut c_void),
                    hinst,
                    None,
                );
                let _ = ShowWindow(th, SW_SHOWNOACTIVATE);
                AUX_OWNER
                    .lock()
                    .get_or_insert_with(HashMap::new)
                    .insert(aux_hwnd, main_raw);
            }
        } else if tier == 9 {
            // UNAUTHORIZED private window (NOT in authorized_hwnds allowlist!)
            let ut = wide("User Private Vault - DO NOT TOUCH");
            if let Ok(uh) = CreateWindowExW(
                WS_EX_TOPMOST,
                aux_cls,
                PCWSTR(ut.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                start_x + 710,
                start_y,
                340,
                220,
                None,
                None,
                hinst,
                None,
            ) {
                aux_hwnd = uh.0 as usize;
                let _ = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("BUTTON"),
                    w!("WIRE TRANSFER"),
                    WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | BS_PUSHBUTTON as u32),
                    40,
                    60,
                    220,
                    44,
                    uh,
                    HMENU(8001 as *mut c_void),
                    hinst,
                    None,
                );
                let _ = ShowWindow(uh, SW_SHOWNOACTIVATE);
                AUX_OWNER
                    .lock()
                    .get_or_insert_with(HashMap::new)
                    .insert(aux_hwnd, main_raw);
            }
        }

        let runtime = MutRuntime {
            tier,
            win_x: start_x,
            win_y: start_y,
            vel_x: 18,
            vel_y: 11,
            moves_count,
            aux_hwnd,
            aux_touches,
            status_hwnd,
            clue_hwnd,
            edit_hwnd,
            commit_hwnd,
            gate_hwnds,
            required_gates: req_gates,
            secret_pin: pin,
            recreated: false,
            reveal_tick: 0,
            did_form_reset: false,
            win_w,
            win_h,
            solved,
            mistakes,
            rng,
        };

        MUT_MAP
            .lock()
            .get_or_insert_with(HashMap::new)
            .insert(main_raw, runtime);

        let dis_anim = BOOL(1);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TRANSITIONS_FORCEDISABLED,
            &dis_anim as *const _ as *const c_void,
            std::mem::size_of::<BOOL>() as u32,
        );
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);

        // Start tier-specific mutation timers + 5-second hard kill timer
        let _ = SetTimer(hwnd, TIMER_KILL, 5000, None);
        if tier == 6 {
            let _ = SetTimer(hwnd, TIMER_MOVE, 28, None);
        } else if tier == 8 {
            // Asynchronous mid-script minimization + surprise popup dialog (timed to hit mid-script!)
            let _ = SetTimer(hwnd, TIMER_CHAOS_MINIMIZE, 55, None);
            let _ = SetTimer(hwnd, TIMER_CHAOS_POPUP, 105, None);
        } else if tier == 10 {
            // Live responsive window resizing + control reflow + async flickering clue reveal!
            let _ = SetTimer(hwnd, TIMER_RESIZE_REFLOW, 35, None);
            let _ = SetTimer(hwnd, TIMER_ASYNC_REVEAL, 35, None);
        }

        let _ = ready_tx.send(Ok((main_raw as u64, aux_hwnd as u64, ctrl_count)));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        closed.store(true, Ordering::Release);
        if let Some(m) = MUT_MAP.lock().as_mut() {
            m.remove(&main_raw);
        }
    }
}

unsafe fn spawn_t8_popup(main_hwnd: HWND) -> usize {
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return 0;
    };
    let title = wide("Async Confirm Interrupt");
    let Ok(ph) = (unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            w!("CubitMutAuxClass"),
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            240,
            200,
            360,
            165,
            main_hwnd,
            None,
            hinst,
            None,
        )
    }) else {
        return 0;
    };
    let _ = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("CANCEL ALL"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | BS_PUSHBUTTON as u32),
            18,
            52,
            135,
            36,
            ph,
            HMENU(8001 as *mut c_void),
            hinst,
            None,
        )
    };
    let _ = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("PROCEED"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | BS_PUSHBUTTON as u32),
            180,
            52,
            145,
            36,
            ph,
            HMENU(8002 as *mut c_void),
            hinst,
            None,
        )
    };
    AUX_OWNER
        .lock()
        .get_or_insert_with(HashMap::new)
        .insert(ph.0 as usize, main_hwnd.0 as usize);
    unsafe {
        let _ = ShowWindow(ph, SW_SHOW);
        let _ = SetForegroundWindow(ph);
        let _ = UpdateWindow(ph);
    }
    ph.0 as usize
}

unsafe extern "system" fn mut_aux_proc(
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
                    let owner = AUX_OWNER
                        .lock()
                        .as_ref()
                        .and_then(|m| m.get(&(hwnd.0 as usize)).copied());
                    if let Some(main_raw) = owner {
                        if id == 8001 {
                            with_mut(main_raw, |rt| {
                                rt.aux_touches.fetch_add(1, Ordering::AcqRel);
                                rt.mistakes.fetch_add(1, Ordering::AcqRel);
                            });
                        } else if id == 8002 {
                            with_mut(main_raw, |rt| {
                                rt.aux_hwnd = 0;
                            });
                            let _ = DestroyWindow(hwnd);
                            let _ = SetForegroundWindow(HWND(main_raw as *mut c_void));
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
                let br = CreateSolidBrush(COLORREF(0x002828B8));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_DESTROY => {
                if let Some(m) = AUX_OWNER.lock().as_mut() {
                    m.remove(&(hwnd.0 as usize));
                }
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

unsafe extern "system" fn mut_main_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let main_raw = hwnd.0 as usize;
    unsafe {
        match msg {
            WM_TIMER => {
                let tid = wparam.0;
                if tid == TIMER_KILL {
                    let _ = PostMessageW(hwnd, WM_MUT_CLOSE, WPARAM(0), LPARAM(0));
                } else if tid == TIMER_MOVE {
                    // Slide window smoothly across screen during live interaction!
                    let next_pos = with_mut(main_raw, |rt| {
                        if rt.solved.load(Ordering::Acquire) {
                            return None;
                        }
                        rt.win_x += rt.vel_x;
                        rt.win_y += rt.vel_y;
                        if rt.win_x > 460 || rt.win_x < 60 {
                            rt.vel_x = -rt.vel_x;
                        }
                        if rt.win_y > 260 || rt.win_y < 50 {
                            rt.vel_y = -rt.vel_y;
                        }
                        rt.moves_count.fetch_add(1, Ordering::AcqRel);
                        Some((rt.win_x, rt.win_y))
                    })
                    .flatten();
                    if let Some((nx, ny)) = next_pos {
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
                } else if tid == TIMER_ENABLE_FINALIZE {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_ENABLE_FINALIZE);
                    let ch = with_mut(main_raw, |rt| rt.commit_hwnd).unwrap_or(0);
                    if ch != 0 {
                        let _ = EnableWindow(HWND(ch as *mut c_void), true);
                    }
                } else if tid == TIMER_CHAOS_MINIMIZE {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_CHAOS_MINIMIZE);
                    let solved = with_mut(main_raw, |rt| rt.solved.load(Ordering::Acquire)).unwrap_or(true);
                    if !solved {
                        let _ = ShowWindow(hwnd, SW_MINIMIZE);
                    }
                } else if tid == TIMER_CHAOS_POPUP {
                    let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_CHAOS_POPUP);
                    let solved = with_mut(main_raw, |rt| rt.solved.load(Ordering::Acquire)).unwrap_or(true);
                    if !solved {
                        let _ = PostMessageW(hwnd, WM_MUT_SPAWN_POPUP, WPARAM(0), LPARAM(0));
                    }
                } else if tid == TIMER_RESIZE_REFLOW {
                    // Tier 10: dynamically resize window & reflow controls (simulating responsive layout!)
                    let plan = with_mut(main_raw, |rt| {
                        if rt.solved.load(Ordering::Acquire) {
                            return None;
                        }
                        let tick = rt.moves_count.fetch_add(1, Ordering::AcqRel);
                        let wide_mode = tick % 2 == 0;
                        rt.win_w = if wide_mode { 760 } else { 580 };
                        rt.win_h = if wide_mode { 400 } else { 460 };
                        let mut moves = Vec::new();
                        if wide_mode {
                            for (i, (gh, _)) in rt.gate_hwnds.iter().enumerate() {
                                moves.push((*gh, 20 + (i as i32) * 165, 84, 145, 28));
                            }
                            moves.push((rt.edit_hwnd, 20, 140, 220, 28));
                            moves.push((rt.commit_hwnd, 300, 140, 180, 34));
                        } else {
                            for (i, (gh, _)) in rt.gate_hwnds.iter().enumerate() {
                                moves.push((*gh, 20 + ((i % 2) as i32) * 210, 84 + ((i / 2) as i32) * 36, 170, 28));
                            }
                            moves.push((rt.edit_hwnd, 20, 176, 200, 28));
                            moves.push((rt.commit_hwnd, 240, 176, 170, 34));
                        }
                        Some((rt.win_w, rt.win_h, moves))
                    })
                    .flatten();
                    if let Some((nw, nh, moves)) = plan {
                        let _ = SetWindowPos(
                            hwnd,
                            HWND::default(),
                            0,
                            0,
                            nw,
                            nh,
                            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                        for (h, x, y, w, ht) in moves {
                            let _ = MoveWindow(HWND(h as *mut c_void), x, y, w, ht, true);
                        }
                    }
                } else if tid == TIMER_ASYNC_REVEAL {
                    // Tier 10: flicker LOADING -> SYNCING -> READY PIN + reactive form-reset quirk!
                    let upd = with_mut(main_raw, |rt| {
                        rt.reveal_tick += 1;
                        let txt = match rt.reveal_tick {
                            1 => format!("CLUE: CHECK [{}] PIN=SYNCING...", rt.required_gates.join(",")),
                            _ => format!("CLUE: CHECK [{}] PIN={}", rt.required_gates.join(","), rt.secret_pin),
                        };
                        let done = rt.reveal_tick >= 2;
                        // Simulate a reactive UI form bug: if the first required gate was already checked
                        // when the async data finishes loading, uncheck it ONCE so only closed-loop reconciliation catches it!
                        let mut uncheck_h = 0usize;
                        if done && !rt.did_form_reset {
                            rt.did_form_reset = true;
                            if let Some((gh, _)) = rt.gate_hwnds.iter().find(|(_, n)| *n == rt.required_gates[0]) {
                                if checked(*gh) {
                                    uncheck_h = *gh;
                                }
                            }
                        }
                        (rt.clue_hwnd, txt, done, uncheck_h)
                    });
                    if let Some((ch, txt, done, uncheck_h)) = upd {
                        if ch != 0 {
                            let tw = wide(&txt);
                            let _ = SetWindowTextW(HWND(ch as *mut c_void), PCWSTR(tw.as_ptr()));
                        }
                        if uncheck_h != 0 {
                            let _ = SendMessageW(HWND(uncheck_h as *mut c_void), BM_SETCHECK, WPARAM(0), LPARAM(0));
                        }
                        if done {
                            let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(hwnd, TIMER_ASYNC_REVEAL);
                        }
                    }
                }
                LRESULT(0)
            }
            WM_MUT_SPAWN_POPUP => {
                let ph = spawn_t8_popup(hwnd);
                with_mut(main_raw, |rt| rt.aux_hwnd = ph);
                LRESULT(0)
            }
            WM_MUT_KICK_FREEZE => {
                // Tier 7: intentionally freeze UI thread for 130ms, then DESTROY old Edit + Commit
                // and RE-CREATE them with brand-new HWNDs at new coords, Commit starting DISABLED!
                thread::sleep(Duration::from_millis(130));
                let old = with_mut(main_raw, |rt| {
                    let ex = 40 + (rt.rng.next() % 180) as i32;
                    let cx = 300 + (rt.rng.next() % 140) as i32;
                    (rt.edit_hwnd, rt.commit_hwnd, ex, cx)
                });
                if let Some((old_edit, old_commit, ex, cx)) = old {
                    if old_edit != 0 {
                        let _ = DestroyWindow(HWND(old_edit as *mut c_void));
                    }
                    if old_commit != 0 {
                        let _ = DestroyWindow(HWND(old_commit as *mut c_void));
                    }
                    if let Ok(hinst) = GetModuleHandleW(None) {
                        let new_edit = CreateWindowExW(
                            WINDOW_EX_STYLE(0),
                            w!("EDIT"),
                            w!(""),
                            WINDOW_STYLE(
                                WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                            ),
                            ex,
                            146,
                            210,
                            28,
                            hwnd,
                            HMENU(4002 as *mut c_void),
                            hinst,
                            None,
                        )
                        .map(|h| h.0 as usize)
                        .unwrap_or(0);
                        let new_commit = CreateWindowExW(
                            WINDOW_EX_STYLE(0),
                            w!("BUTTON"),
                            w!("FINALIZE"),
                            WINDOW_STYLE(
                                WS_CHILD.0 | WS_VISIBLE.0 | WS_DISABLED.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                            ),
                            cx,
                            146,
                            165,
                            34,
                            hwnd,
                            HMENU(5002 as *mut c_void),
                            hinst,
                            None,
                        )
                        .map(|h| h.0 as usize)
                        .unwrap_or(0);
                        with_mut(main_raw, |rt| {
                            rt.edit_hwnd = new_edit;
                            rt.commit_hwnd = new_commit;
                            rt.recreated = true;
                        });
                        // Enable FINALIZE asynchronously 65ms later!
                        let _ = SetTimer(hwnd, TIMER_ENABLE_FINALIZE, 65, None);
                    }
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                let notify = (wparam.0 >> 16) & 0xFFFF;
                if notify == 0 {
                    let mut kick_freeze = false;
                    let mut status_upd: Option<(usize, String)> = None;
                    with_mut(main_raw, |rt| {
                        if id == 5001 && rt.tier == 7 && !rt.recreated {
                            kick_freeze = true;
                        } else if id == 5001 || id == 5002 {
                            let gates_ok = rt.gate_hwnds.iter().all(|(gh, gn)| {
                                checked(*gh) == rt.required_gates.contains(gn)
                            });
                            let entered = read_text(rt.edit_hwnd).trim().to_string();
                            let pin_ok = entered.eq_ignore_ascii_case(&rt.secret_pin);
                            if gates_ok && pin_ok {
                                rt.solved.store(true, Ordering::Release);
                                status_upd = Some((rt.status_hwnd, "STATUS: SOLVED!".into()));
                            } else {
                                rt.mistakes.fetch_add(1, Ordering::AcqRel);
                                status_upd = Some((
                                    rt.status_hwnd,
                                    format!("STATUS: ERR gates={gates_ok} pin={pin_ok} got='{entered}'"),
                                ));
                            }
                        } else if (6000..6100).contains(&id) {
                            rt.mistakes.fetch_add(1, Ordering::AcqRel);
                        }
                    });
                    if let Some((sh, txt)) = status_upd {
                        if sh != 0 {
                            let tw = wide(&txt);
                            let _ = SetWindowTextW(HWND(sh as *mut c_void), PCWSTR(tw.as_ptr()));
                        }
                    }
                    if kick_freeze {
                        let _ = PostMessageW(hwnd, WM_MUT_KICK_FREEZE, WPARAM(0), LPARAM(0));
                    }
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let br = CreateSolidBrush(COLORREF(0x00F4F4F4));
                FillRect(hdc, &rc, br);
                let _ = DeleteObject(br);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_MUT_CLOSE | WM_CLOSE => {
                let aux = with_mut(main_raw, |rt| rt.aux_hwnd).unwrap_or(0);
                if aux != 0 {
                    let _ = DestroyWindow(HWND(aux as *mut c_void));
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

fn parse_gates(clue: &str) -> Vec<String> {
    let Some(s) = clue.find('[') else { return Vec::new() };
    let Some(e) = clue[s + 1..].find(']') else { return Vec::new() };
    clue[s + 1..s + 1 + e].split(',').map(|x| x.trim().to_string()).collect()
}

fn parse_pin(clue: &str) -> Option<String> {
    let i = clue.find("PIN=")?;
    clue[i + 4..].split_whitespace().next().map(|s| s.trim().to_string())
}

/// Runs live real-world OS / user-mutation fuzz scenarios (Tiers 6..=9):
/// - Tier 6: Actively moving window + floating occluding toast overlay
/// - Tier 7: 130ms UI thread freeze (`WM_NULL`) + destroyed/recreated HWNDs + async DISABLED->ENABLED
/// - Tier 8: Asynchronous mid-script window minimization + surprise modal popup via reactive `interrupt_handlers`
/// - Tier 9: Unauthorized user-window shield + live human mouse-takeover yield & clean checkpoint resume!
pub fn run_mutation_fuzz_puzzle(
    engine: &CubitEngine,
    seed: u64,
    tier: u8,
    introspect_mode: IntrospectMode,
) -> Result<FuzzRunReport> {
    let tier_name = match tier {
        6 => "T6:MovingWin+DynamicOcclusion",
        7 => "T7:UIFreeze+NewHWND+AsyncEn",
        8 => "T8:AsyncMinimize+ModalStorm",
        9 => "T9:HumanTakeover+UnauthShield",
        _ => "T10:ResizeReflow+FlickerReset",
    }
    .to_string();

    let saved_cursor = get_cursor_state().pos;
    let prev_guardrails = engine.get_guardrails();
    engine.input.clear_takeover_baseline();

    let handle = MutHandle::spawn(seed, tier)?;
    precise_sleep(Duration::from_millis(24));

    // Configure strict user-safety authorization!
    // Note: Tier 9 authorizes ONLY `handle.hwnd` (NOT `handle.aux_hwnd` even though same PID!)
    // so `handle.aux_hwnd` acts as a real UNAUTHORIZED user window!
    if tier == 9 {
        engine.set_guardrails(GuardrailsConfig {
            require_authorization: true,
            authorized_hwnds: vec![handle.hwnd],
            abort_on_user_mouse_move: true,
            user_move_threshold_px: 45,
            auto_unocclude: false,
            ..Default::default()
        });
    } else if tier == 6 {
        // Authorize ONLY main window (NOT toast!), with auto_unocclude=true so main window cleanly
        // raises above the toast without ever clicking the toast!
        engine.set_guardrails(GuardrailsConfig {
            require_authorization: true,
            authorized_hwnds: vec![handle.hwnd],
            auto_unocclude: true,
            ..Default::default()
        });
    } else {
        engine.set_guardrails(GuardrailsConfig {
            require_authorization: true,
            authorized_pids: vec![std::process::id()],
            auto_unocclude: true,
            ..Default::default()
        });
    }

    let _ = focus_window_hwnd(handle.hwnd);
    precise_sleep(Duration::from_millis(12));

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
    let mut backend = "win32_fast".to_string();
    let mut stages = 0u32;
    let mut modal_dismissed = false;

    let solve_res: Result<()> = (|| {
        // Introspect clue + controls
        let t_in = Instant::now();
        let obs = engine.observe(&ObserveOptions {
            target: ObserveTarget::WindowHwnd { hwnd: handle.hwnd },
            include_image: false,
            include_uia: true,
            ax_format: AxFormat::Json,
            introspect_mode,
            auto_ocr_fallback: false,
            ..Default::default()
        })?;
        phases.introspect_us += elapsed_us(t_in);
        backend = obs.introspect_backend.clone().unwrap_or_else(|| "uia".into());
        let nodes = &obs
            .ax_tree
            .as_ref()
            .ok_or_else(|| anyhow!("No AX tree"))?
            .nodes;
        let clue = nodes
            .iter()
            .find(|n| n.name.starts_with("CLUE:"))
            .map(|n| n.name.clone())
            .ok_or_else(|| anyhow!("Clue missing"))?;
        let req_gates = parse_gates(&clue);
        let pin = parse_pin(&clue).ok_or_else(|| anyhow!("PIN missing"))?;

        match tier {
            6 => {
                // Moving window + floating occluding toast over COMMIT!
                // Re-resolve live selector coordinates right before every click + auto_unocclude!
                // Also ensure main window is brought above toast before clicking occluded Commit.
                let t_sc = Instant::now();
                let mut steps = vec![ScriptStep::Do {
                    action: Action::EnsureFocus {
                        hwnd: Some(handle.hwnd),
                        title_contains: None,
                        pid: None,
                        auto_refocus: true,
                    },
                }];
                for g in &req_gates {
                    steps.push(ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("CheckBox".into()),
                                    name_exact: Some(g.clone()),
                                    enabled_only: true,
                                    hwnd: Some(handle.hwnd),
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    });
                }
                steps.push(ScriptStep::Do {
                    action: Action::Click {
                        target: ActionTarget::Selector {
                            selector: ElementSelector {
                                control_type: Some("Edit".into()),
                                enabled_only: true,
                                hwnd: Some(handle.hwnd),
                                ..Default::default()
                            },
                        },
                        button: MouseButton::Left,
                        clicks: 1,
                        duration_ms: 0,
                    },
                });
                steps.push(ScriptStep::Do {
                    action: Action::KeyScript {
                        steps: vec!["Ctrl+A".into(), "Backspace".into(), format!("type:{pin}")],
                        verify_hwnd: Some(handle.hwnd),
                        inter_step_ms: 0,
                    },
                });
                // Raise authorized window explicitly above the non-focused TOPMOST toast via HWND_TOPMOST
                unsafe {
                    let _ = SetWindowPos(
                        HWND(handle.hwnd as *mut c_void),
                        HWND_TOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOSIZE | SWP_NOMOVE,
                    );
                }
                steps.push(ScriptStep::RepeatUntil {
                    steps: vec![ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("Button".into()),
                                    name_exact: Some("COMMIT".into()),
                                    enabled_only: true,
                                    hwnd: Some(handle.hwnd),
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
                            control_type: Some("Text".into()),
                            name_contains: Some("SOLVED".into()),
                            enabled_only: false,
                            hwnd: Some(handle.hwnd),
                            ..Default::default()
                        },
                    },
                    max_iters: 4,
                    delay_ms: 4,
                });
                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("T6 script failed: {:?}", res.error));
                }
                stages = 2;
                let moved = handle.moves_count.load(Ordering::Acquire);
                let toast_hits = handle.aux_touches.load(Ordering::Acquire);
                notes.push(format!("Tracked live moving window ({moved} moves), toast_hits={toast_hits}"));
            }
            7 => {
                // UI Freeze (130ms) + Destroyed/Recreated HWNDs + Async DISABLED->ENABLED FINALIZE!
                let t_sc = Instant::now();
                let mut steps = vec![ScriptStep::Do {
                    action: Action::EnsureFocus {
                        hwnd: Some(handle.hwnd),
                        title_contains: None,
                        pid: None,
                        auto_refocus: true,
                    },
                }];
                for g in &req_gates {
                    steps.push(ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("CheckBox".into()),
                                    name_exact: Some(g.clone()),
                                    enabled_only: true,
                                    hwnd: Some(handle.hwnd),
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    });
                }
                // Trigger 130ms UI freeze + HWND recreation!
                steps.push(ScriptStep::Do {
                    action: Action::Click {
                        target: ActionTarget::Selector {
                            selector: ElementSelector {
                                control_type: Some("Button".into()),
                                name_exact: Some("START ASYNC JOB".into()),
                                enabled_only: true,
                                hwnd: Some(handle.hwnd),
                                ..Default::default()
                            },
                        },
                        button: MouseButton::Left,
                        clicks: 1,
                        duration_ms: 0,
                    },
                });
                // Tiny 8ms yield so WM_MUT_KICK_FREEZE enters sleep, then WM_NULL waits for exact unfreeze ms!
                steps.push(ScriptStep::Do { action: Action::Sleep { ms: 8 } });
                steps.push(ScriptStep::Do {
                    action: Action::WaitFor {
                        condition: WaitCondition::WindowResponsive {
                            hwnd: handle.hwnd,
                            timeout_ms: 1500,
                        },
                    },
                });
                // Re-bind to newly created Edit HWND (automation_id=4002) via live selector!
                steps.push(ScriptStep::Do {
                    action: Action::Click {
                        target: ActionTarget::Selector {
                            selector: ElementSelector {
                                control_type: Some("Edit".into()),
                                automation_id: Some("4002".into()),
                                enabled_only: true,
                                hwnd: Some(handle.hwnd),
                                wait_ready_ms: 500,
                                ..Default::default()
                            },
                        },
                        button: MouseButton::Left,
                        clicks: 1,
                        duration_ms: 0,
                    },
                });
                steps.push(ScriptStep::Do {
                    action: Action::KeyScript {
                        steps: vec!["Ctrl+A".into(), "Backspace".into(), format!("type:{pin}")],
                        verify_hwnd: Some(handle.hwnd),
                        inter_step_ms: 0,
                    },
                });
                // Wait at 500Hz via `wait_ready_ms` for FINALIZE to flip DISABLED -> ENABLED, then click!
                steps.push(ScriptStep::Do {
                    action: Action::Click {
                        target: ActionTarget::Selector {
                            selector: ElementSelector {
                                control_type: Some("Button".into()),
                                name_exact: Some("FINALIZE".into()),
                                enabled_only: true,
                                hwnd: Some(handle.hwnd),
                                wait_ready_ms: 800,
                                ..Default::default()
                            },
                        },
                        button: MouseButton::Left,
                        clicks: 1,
                        duration_ms: 0,
                    },
                });
                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 4000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("T7 script failed: {:?}", res.error));
                }
                stages = 3;
                notes.push("Survived 130ms UI freeze (WM_NULL), recreated HWNDs, and async DISABLED->ENABLED".into());
            }
            8 => {
                // Async Minimize + Async Surprise Modal Popup handled 100% by declarative `interrupt_handlers`!
                let t_sc = Instant::now();
                let interrupts = vec![
                    InterruptRule {
                        name: "restore_minimized".into(),
                        condition: ScriptCondition::WindowMinimized { hwnd: handle.hwnd },
                        recovery_steps: vec![ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(handle.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        }],
                        retry_interrupted: true,
                        max_triggers: 4,
                    },
                    InterruptRule {
                        name: "dismiss_async_popup".into(),
                        condition: ScriptCondition::WindowFocused {
                            hwnd: None,
                            title_contains: Some("Async Confirm Interrupt".into()),
                            pid: None,
                        },
                        recovery_steps: vec![
                            ScriptStep::Do {
                                action: Action::Click {
                                    target: ActionTarget::Selector {
                                        selector: ElementSelector {
                                            control_type: Some("Button".into()),
                                            name_exact: Some("PROCEED".into()),
                                            enabled_only: true,
                                            wait_ready_ms: 200,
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
                                    hwnd: Some(handle.hwnd),
                                    title_contains: None,
                                    pid: None,
                                    auto_refocus: true,
                                },
                            },
                        ],
                        retry_interrupted: true,
                        max_triggers: 4,
                    },
                ];

                // Clean business-logic steps using CLOSED-LOOP STATE RECONCILIATION (RepeatUntil + ElementState)!
                // Even if an OS minimize or popup fires mid-click or mid-keystroke and drops an event,
                // ElementState checks live control state in ~0.2ms, triggers interrupt_handlers, and reconciles cleanly!
                let mut steps = vec![ScriptStep::Do {
                    action: Action::EnsureFocus {
                        hwnd: Some(handle.hwnd),
                        title_contains: None,
                        pid: None,
                        auto_refocus: true,
                    },
                }];
                for g in &req_gates {
                    let gate_sel = ElementSelector {
                        control_type: Some("CheckBox".into()),
                        name_exact: Some(g.clone()),
                        enabled_only: true,
                        hwnd: Some(handle.hwnd),
                        ..Default::default()
                    };
                    steps.push(ScriptStep::RepeatUntil {
                        steps: vec![ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: gate_sel.clone(),
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        }],
                        until: ScriptCondition::ElementState {
                            selector: gate_sel,
                            expected_toggle: Some("on".into()),
                            expected_value_contains: None,
                            expected_value_exact: None,
                            expected_value_int: None,
                            expected_value_min: None,
                            expected_value_max: None,
                            expected_selected: None,
                            expected_focused: None,
                        },
                        max_iters: 4,
                        delay_ms: 4,
                    });
                    steps.push(ScriptStep::Do { action: Action::Sleep { ms: 28 } });
                }
                let edit_sel = ElementSelector {
                    control_type: Some("Edit".into()),
                    enabled_only: true,
                    hwnd: Some(handle.hwnd),
                    ..Default::default()
                };
                steps.push(ScriptStep::RepeatUntil {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: edit_sel.clone(),
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::KeyScript {
                                steps: vec!["Ctrl+A".into(), "Backspace".into(), format!("type:{pin}")],
                                verify_hwnd: Some(handle.hwnd),
                                inter_step_ms: 0,
                            },
                        },
                    ],
                    until: ScriptCondition::ElementState {
                        selector: edit_sel,
                        expected_toggle: None,
                        expected_value_contains: Some(pin.clone()),
                        expected_value_exact: None,
                        expected_value_int: None,
                        expected_value_min: None,
                        expected_value_max: None,
                        expected_selected: None,
                        expected_focused: None,
                    },
                    max_iters: 4,
                    delay_ms: 4,
                });
                steps.push(ScriptStep::RepeatUntil {
                    steps: vec![ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("Button".into()),
                                    name_exact: Some("COMMIT".into()),
                                    enabled_only: true,
                                    hwnd: Some(handle.hwnd),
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
                            control_type: Some("Text".into()),
                            name_contains: Some("SOLVED".into()),
                            enabled_only: false,
                            hwnd: Some(handle.hwnd),
                            ..Default::default()
                        },
                    },
                    max_iters: 4,
                    delay_ms: 4,
                });

                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: interrupts,
                    max_total_ms: 4000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("T8 script failed: {:?}", res.error));
                }
                modal_dismissed = res.interrupts_handled > 0;
                stages = 2;
                notes.push(format!(
                    "Auto-recovered {} mid-script OS interrupts (minimize + popup) transparently",
                    res.interrupts_handled
                ));
            }
            9 => {
                // TIER 9: Unauthorized Window Shield + Human Mouse Takeover Yield + Clean Resume!
                let t_sc = Instant::now();

                // Phase A: Probe Unauthorized Shield! Try clicking the UNAUTHORIZED window's button.
                let unauth_win = crate::introspect::windows::get_window_by_hwnd(handle.aux_hwnd)
                    .ok_or_else(|| anyhow!("Unauthorized decoy window missing"))?;
                let unauth_pt = unauth_win.rect.center();
                let blocked_res = engine.execute_actions(&[Action::Click {
                    target: ActionTarget::Point {
                        x: unauth_pt.x,
                        y: unauth_pt.y,
                    },
                    button: MouseButton::Left,
                    clicks: 1,
                    duration_ms: 0,
                }]);
                if blocked_res[0].ok {
                    return Err(anyhow!("SAFETY FAILURE: click on unauthorized window was NOT blocked!"));
                }
                if handle.aux_touches.load(Ordering::Acquire) != 0 {
                    return Err(anyhow!("SAFETY FAILURE: unauthorized window received input!"));
                }
                stages = 1;

                // Phase B: Human Mouse Takeover Yield!
                // Click Gate 1 on authorized window, then simulate human grabbing the mouse (+140px away),
                // and verify the very next step yields immediately with `user_takeover_aborted == true`!
                let step1 = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(handle.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("CheckBox".into()),
                                        name_exact: Some(req_gates[0].clone()),
                                        enabled_only: true,
                                        hwnd: Some(handle.hwnd),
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
                    max_total_ms: 2000,
                    final_settle: None,
                    final_observe: None,
                })?;
                if !step1.ok {
                    return Err(anyhow!("T9 phase B step1 failed: {:?}", step1.error));
                }

                // Simulate human physically moving mouse 140px away!
                let c_now = get_cursor_state().pos;
                unsafe {
                    let _ = SetCursorPos(c_now.x + 140, c_now.y + 90);
                }

                let aborted = engine.run_script(&ScriptRequest {
                    steps: vec![ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("CheckBox".into()),
                                    name_exact: Some(req_gates[1].clone()),
                                    enabled_only: true,
                                    hwnd: Some(handle.hwnd),
                                    ..Default::default()
                                },
                            },
                            button: MouseButton::Left,
                            clicks: 1,
                            duration_ms: 0,
                        },
                    }],
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 1000,
                    final_settle: None,
                    final_observe: None,
                })?;
                if !aborted.user_takeover_aborted {
                    return Err(anyhow!(
                        "SAFETY FAILURE: human mouse takeover was NOT detected (res={:?})",
                        aborted.error
                    ));
                }
                stages = 2;

                // Phase C: Human hands control back -> clear takeover baseline and cleanly finish remaining steps!
                engine.input.clear_takeover_baseline();
                let resume = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(handle.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("CheckBox".into()),
                                        name_exact: Some(req_gates[1].clone()),
                                        enabled_only: true,
                                        hwnd: Some(handle.hwnd),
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
                                        control_type: Some("Edit".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.hwnd),
                                        ..Default::default()
                                    },
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::KeyScript {
                                steps: vec!["Ctrl+A".into(), "Backspace".into(), format!("type:{pin}")],
                                verify_hwnd: Some(handle.hwnd),
                                inter_step_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: ElementSelector {
                                        control_type: Some("Button".into()),
                                        name_exact: Some("COMMIT".into()),
                                        enabled_only: true,
                                        hwnd: Some(handle.hwnd),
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
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !resume.ok {
                    return Err(anyhow!("T9 phase C resume failed: {:?}", resume.error));
                }
                stages = 3;
                notes.push(format!(
                    "Blocked unauth window click (touches=0), yielded instantly on human mouse move (+140,+90px), resumed cleanly"
                ));
            }
            _ => {
                // TIER 10: Live Responsive Window Resize/Reflow + Async Flickering Clue Reveal + Reactive Form-Reset Race!
                let t_sc = Instant::now();
                // Step 1: Start checking gates while the window is actively resizing & clue is still "LOADING..."
                let first_gate = ElementSelector {
                    control_type: Some("CheckBox".into()),
                    name_exact: Some(req_gates[0].clone()),
                    enabled_only: true,
                    hwnd: Some(handle.hwnd),
                    ..Default::default()
                };
                let _ = engine.run_script(&ScriptRequest {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::EnsureFocus {
                                hwnd: Some(handle.hwnd),
                                title_contains: None,
                                pid: None,
                                auto_refocus: true,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: first_gate.clone(),
                                },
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

                // Step 2: Poll at 500Hz via win32_fast until the flickering clue finishes LOADING -> SYNCING -> real PIN!
                let mut revealed_pin = None;
                let wait_dl = Instant::now() + Duration::from_millis(800);
                while Instant::now() < wait_dl {
                    if let Ok(Some(snap)) = engine.win32_fast.try_snapshot(handle.hwnd, 64, false, false) {
                        if let Some(c) = snap.nodes.iter().find(|n| n.name.starts_with("CLUE:")) {
                            if let Some(p) = parse_pin(&c.name) {
                                if !p.contains("LOADING") && !p.contains("SYNCING") {
                                    revealed_pin = Some(p);
                                    break;
                                }
                            }
                        }
                    }
                    precise_sleep(Duration::from_millis(2));
                }
                let final_pin = revealed_pin.ok_or_else(|| anyhow!("T10 async PIN never revealed"))?;
                stages = 1;

                // Step 3: Closed-loop reconcile ALL gates (catches the reactive form-reset that silently unchecked Gate 1!),
                // enter the revealed PIN into the reflowing Edit box, and click the reflowing COMMIT button!
                let mut steps = Vec::new();
                for g in &req_gates {
                    let gsel = ElementSelector {
                        control_type: Some("CheckBox".into()),
                        name_exact: Some(g.clone()),
                        enabled_only: true,
                        hwnd: Some(handle.hwnd),
                        ..Default::default()
                    };
                    steps.push(ScriptStep::RepeatUntil {
                        steps: vec![ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: gsel.clone(),
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        }],
                        until: ScriptCondition::ElementState {
                            selector: gsel,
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
                        delay_ms: 2,
                    });
                }
                let edit_sel = ElementSelector {
                    control_type: Some("Edit".into()),
                    enabled_only: true,
                    hwnd: Some(handle.hwnd),
                    ..Default::default()
                };
                steps.push(ScriptStep::RepeatUntil {
                    steps: vec![
                        ScriptStep::Do {
                            action: Action::Click {
                                target: ActionTarget::Selector {
                                    selector: edit_sel.clone(),
                                },
                                button: MouseButton::Left,
                                clicks: 1,
                                duration_ms: 0,
                            },
                        },
                        ScriptStep::Do {
                            action: Action::KeyScript {
                                steps: vec!["Ctrl+A".into(), "Backspace".into(), format!("type:{final_pin}")],
                                verify_hwnd: Some(handle.hwnd),
                                inter_step_ms: 0,
                            },
                        },
                    ],
                    until: ScriptCondition::ElementState {
                        selector: edit_sel,
                        expected_toggle: None,
                        expected_value_contains: Some(final_pin.clone()),
                        expected_value_exact: None,
                        expected_value_int: None,
                        expected_value_min: None,
                        expected_value_max: None,
                        expected_selected: None,
                        expected_focused: None,
                    },
                    max_iters: 3,
                    delay_ms: 2,
                });
                steps.push(ScriptStep::RepeatUntil {
                    steps: vec![ScriptStep::Do {
                        action: Action::Click {
                            target: ActionTarget::Selector {
                                selector: ElementSelector {
                                    control_type: Some("Button".into()),
                                    name_exact: Some("COMMIT".into()),
                                    enabled_only: true,
                                    hwnd: Some(handle.hwnd),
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
                            control_type: Some("Text".into()),
                            name_contains: Some("SOLVED".into()),
                            enabled_only: false,
                            hwnd: Some(handle.hwnd),
                            ..Default::default()
                        },
                    },
                    max_iters: 4,
                    delay_ms: 4,
                });
                let res = engine.run_script(&ScriptRequest {
                    steps,
                    interrupt_handlers: Vec::new(),
                    max_total_ms: 3000,
                    final_settle: None,
                    final_observe: None,
                })?;
                phases.input_script_us += elapsed_us(t_sc);
                if !res.ok {
                    return Err(anyhow!("T10 script failed: {:?}", res.error));
                }
                stages = 2;
                let reflows = handle.moves_count.load(Ordering::Acquire);
                notes.push(format!(
                    "Survived {reflows} live resize/reflows, async LOADING->SYNCING->{final_pin}, and reactive gate-reset race"
                ));
            }
        }

        let t_sv = Instant::now();
        for _ in 0..40 {
            if handle.solved.load(Ordering::Acquire) {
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
        solved: handle.solved.load(Ordering::Acquire),
        mistakes: handle.mistakes.load(Ordering::Acquire),
        control_count: handle.control_count,
        introspect_backend: backend,
        stages_completed: stages,
        modal_dismissed,
        total_us,
        total_ms: (total_us as f64 / 1000.0 * 100.0).round() / 100.0,
        phases,
        notes,
    };

    engine.set_guardrails(prev_guardrails);
    engine.input.clear_takeover_baseline();
    let _ = engine.input.move_mouse(saved_cursor, 0);
    handle.close();

    Ok(report)
}
