use crate::dpi::init_dpi_awareness;
use anyhow::{Result, anyhow};
use crossbeam_channel::bounded;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DeleteObject, EndPaint, FillRect, InvalidateRect, PAINTSTRUCT,
    UpdateWindow,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DefWindowProcW,
    DestroyWindow, DispatchMessageW, ES_AUTOHSCROLL, GetMessageW, HMENU, MSG, PostMessageW,
    PostQuitMessage, RegisterClassW, SW_SHOW, SetForegroundWindow, SetWindowTextW, ShowWindow,
    TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_PAINT,
    WM_USER, WNDCLASSW, WS_BORDER, WS_CHILD, WS_EX_TOPMOST, WS_OVERLAPPEDWINDOW, WS_TABSTOP,
    WS_VISIBLE,
};
use windows::core::{PCWSTR, w};

const ID_BTN_INC: usize = 1001;
const ID_CHK_TOGGLE: usize = 1002;
const ID_EDIT_BOX: usize = 1003;
const WM_CUBIT_CLOSE: u32 = WM_USER + 42;

/// Handle to a live native Win32 test window used for safe, deterministic closed-loop
/// latency benchmarks and end-to-end automation verification.
pub struct TestTargetWindow {
    pub hwnd: u64,
    pub click_count: Arc<AtomicU32>,
    pub toggle_count: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
}

struct WindowState {
    click_count: Arc<AtomicU32>,
    toggle_count: Arc<AtomicU32>,
    label_hwnd: usize,
}

fn active_states() -> &'static parking_lot::Mutex<HashMap<usize, WindowState>> {
    static MAP: OnceLock<parking_lot::Mutex<HashMap<usize, WindowState>>> = OnceLock::new();
    MAP.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

impl TestTargetWindow {
    pub fn spawn() -> Result<Self> {
        Self::spawn_with_opts(false)
    }

    pub fn spawn_topmost() -> Result<Self> {
        Self::spawn_with_opts(true)
    }

    fn spawn_with_opts(topmost: bool) -> Result<Self> {
        init_dpi_awareness();
        let click_count = Arc::new(AtomicU32::new(0));
        let toggle_count = Arc::new(AtomicU32::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let (tx, rx) = bounded::<Result<u64>>(1);
        let cc = Arc::clone(&click_count);
        let tc = Arc::clone(&toggle_count);
        let cl = Arc::clone(&closed);

        let handle = thread::Builder::new()
            .name("cubit-test-target".into())
            .spawn(move || {
                run_window_thread(cc, tc, cl, topmost, tx);
            })?;

        let hwnd = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .map_err(|_| anyhow!("Timed out waiting for test target window creation"))??;

        Ok(Self {
            hwnd,
            click_count,
            toggle_count,
            closed,
            join_handle: Some(handle),
        })
    }

    pub fn clicks(&self) -> u32 {
        self.click_count.load(Ordering::Acquire)
    }

    pub fn toggles(&self) -> u32 {
        self.toggle_count.load(Ordering::Acquire)
    }

    pub fn close(mut self) {
        self.close_inner();
    }

    fn close_inner(&mut self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = PostMessageW(
                    HWND(self.hwnd as *mut c_void),
                    WM_CUBIT_CLOSE,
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

impl Drop for TestTargetWindow {
    fn drop(&mut self) {
        self.close_inner();
    }
}

/// Runs the test target window in the foreground until the user closes it.
pub fn run_standalone_test_target() -> Result<()> {
    let win = TestTargetWindow::spawn()?;
    println!(
        "Cubit Test Target running (HWND=0x{:X}). Close the window to exit.",
        win.hwnd
    );
    let mut win = win;
    if let Some(h) = win.join_handle.take() {
        let _ = h.join();
    }
    win.closed.store(true, Ordering::Release);
    Ok(())
}

fn run_window_thread(
    click_count: Arc<AtomicU32>,
    toggle_count: Arc<AtomicU32>,
    closed: Arc<AtomicBool>,
    topmost: bool,
    ready_tx: crossbeam_channel::Sender<Result<u64>>,
) {
    unsafe {
        let hinst = match GetModuleHandleW(None) {
            Ok(h) => h,
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow!("GetModuleHandleW failed: {e}")));
                return;
            }
        };

        let class_name = w!("CubitLatencyTestTargetClass");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let ex_style = if topmost {
            WS_EX_TOPMOST
        } else {
            WINDOW_EX_STYLE(0)
        };
        let hwnd = match CreateWindowExW(
            ex_style,
            class_name,
            w!("Cubit Latency Test Target"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            120,
            120,
            520,
            320,
            None,
            None,
            hinst,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow!("CreateWindowExW failed: {e}")));
                return;
            }
        };

        // Native Button
        let _ = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Increment Counter"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32),
            24,
            24,
            180,
            40,
            hwnd,
            HMENU(ID_BTN_INC as *mut c_void),
            hinst,
            None,
        );

        // Native CheckBox
        let _ = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            w!("Toggle Mode"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32),
            224,
            24,
            150,
            40,
            hwnd,
            HMENU(ID_CHK_TOGGLE as *mut c_void),
            hinst,
            None,
        );

        // Native Edit box
        let _ = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("EDIT"),
            w!(""),
            WINDOW_STYLE(
                WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
            ),
            24,
            82,
            440,
            32,
            hwnd,
            HMENU(ID_EDIT_BOX as *mut c_void),
            hinst,
            None,
        );

        // Status static text label
        let label_hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!("Count: 0"),
            WS_CHILD | WS_VISIBLE,
            24,
            130,
            300,
            28,
            hwnd,
            HMENU(1004 as *mut c_void),
            hinst,
            None,
        )
        .unwrap_or_default();

        active_states().lock().insert(
            hwnd.0 as usize,
            WindowState {
                click_count,
                toggle_count,
                label_hwnd: label_hwnd.0 as usize,
            },
        );

        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = UpdateWindow(hwnd);

        let _ = ready_tx.send(Ok(hwnd.0 as u64));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        closed.store(true, Ordering::Release);
        active_states().lock().remove(&(hwnd.0 as usize));
    }
}

unsafe extern "system" fn wnd_proc(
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
                if id == ID_BTN_INC && notify == 0 {
                    if let Some(st) = active_states().lock().get(&(hwnd.0 as usize)) {
                        let c = st.click_count.fetch_add(1, Ordering::AcqRel) + 1;
                        let text: Vec<u16> = format!("Count: {c}\0").encode_utf16().collect();
                        let _ = SetWindowTextW(
                            HWND(st.label_hwnd as *mut c_void),
                            PCWSTR(text.as_ptr()),
                        );
                    }
                    let _ = InvalidateRect(hwnd, None, true);
                    let _ = UpdateWindow(hwnd);
                } else if id == ID_CHK_TOGGLE && notify == 0 {
                    if let Some(st) = active_states().lock().get(&(hwnd.0 as usize)) {
                        st.toggle_count.fetch_add(1, Ordering::AcqRel);
                    }
                    let _ = InvalidateRect(hwnd, None, true);
                    let _ = UpdateWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                // Clean background
                let bg = CreateSolidBrush(COLORREF(0x00F4F4F4));
                FillRect(hdc, &ps.rcPaint, bg);
                let _ = DeleteObject(bg);

                // High-contrast color-flipping swatch so every click guarantees an immediate visible dirty rect!
                let count = active_states()
                    .lock()
                    .get(&(hwnd.0 as usize))
                    .map(|s| s.click_count.load(Ordering::Acquire))
                    .unwrap_or(0);
                let palette = [
                    0x00D86820, // blue-orange
                    0x0030A840, // green
                    0x003030DC, // red
                    0x00C830A8, // purple
                    0x0020B8D8, // gold
                ];
                let swatch_color = palette[(count as usize) % palette.len()];
                let swatch_rect = RECT {
                    left: 24,
                    top: 170,
                    right: 464,
                    bottom: 255,
                };
                let brush = CreateSolidBrush(COLORREF(swatch_color));
                FillRect(hdc, &swatch_rect, brush);
                let _ = DeleteObject(brush);

                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_CUBIT_CLOSE | WM_CLOSE => {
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
