use crate::dpi::init_dpi_awareness;
use crate::types::{CursorState, MonitorInfo, Point, Rect, WindowInfo};
use anyhow::{Result, anyhow};
use std::ffi::c_void;
use std::mem::size_of;
use windows::Win32::Foundation::{BOOL, CloseHandle, HWND, LPARAM, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWMWA_CLOAKED, DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    ClientToScreen, EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CURSOR_SHOWING, CURSORINFO, EnumWindows, GA_ROOT, GA_ROOTOWNER,
    GUI_INMENUMODE, GUI_INMOVESIZE, GUI_POPUPMENUMODE, GUITHREADINFO, GW_OWNER, GWL_EXSTYLE,
    GetAncestor, GetClassNameW, GetClientRect, GetClipCursor, GetCursorInfo, GetForegroundWindow,
    GetGUIThreadInfo, GetSystemMetrics, GetWindow, GetWindowLongW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, HWND_NOTOPMOST, HWND_TOPMOST,
    IsHungAppWindow, IsIconic, IsWindow, IsWindowVisible, IsZoomed, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SMTO_ABORTIFHUNG, SMTO_BLOCK,
    SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SendMessageTimeoutW,
    SetForegroundWindow, SetWindowPos, ShowWindow, WM_NULL, WS_EX_TOPMOST, WindowFromPoint,
};
use windows::core::PWSTR;

/// Returns whether the current Cubit process itself is elevated (Admin).
pub fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let elevated = query_token_elevation(token).unwrap_or(false);
        let _ = CloseHandle(token);
        elevated
    }
}

unsafe fn query_token_elevation(token: windows::Win32::Foundation::HANDLE) -> Option<bool> {
    let mut elev = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if ok.is_ok() {
        Some(elev.TokenIsElevated != 0)
    } else {
        None
    }
}

/// Checks whether a target process PID is running elevated.
/// If Cubit is non-elevated and cannot query the process token due to access denied,
/// returns `Some(true)` as a UIPI indicator when the process exists.
pub fn is_process_elevated(pid: u32) -> Option<bool> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let proc = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => {
                // Access denied on an existing process from a standard user strongly indicates elevation/PPL.
                return if !is_current_process_elevated() {
                    Some(true)
                } else {
                    None
                };
            }
        };
        let mut token = windows::Win32::Foundation::HANDLE::default();
        let res = if OpenProcessToken(proc, TOKEN_QUERY, &mut token).is_ok() {
            let e = query_token_elevation(token);
            let _ = CloseHandle(token);
            e
        } else if !is_current_process_elevated() {
            Some(true)
        } else {
            None
        };
        let _ = CloseHandle(proc);
        res
    }
}

/// Enumerates all attached physical monitors with exact DPI and physical bounds.
pub fn list_monitors() -> Vec<MonitorInfo> {
    init_dpi_awareness();
    let mut monitors: Vec<MonitorInfo> = Vec::new();

    unsafe extern "system" fn enum_proc(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let list = unsafe { &mut *(lparam.0 as *mut Vec<MonitorInfo>) };
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut info.monitorInfo as *mut _ as *mut _) }.as_bool() {
            let r = info.monitorInfo.rcMonitor;
            let w = info.monitorInfo.rcWork;
            let mut dpi_x = 96u32;
            let mut dpi_y = 96u32;
            let _ = unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };
            let name_len = info
                .szDevice
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.szDevice.len());
            let name = String::from_utf16_lossy(&info.szDevice[..name_len]);
            let is_primary = (info.monitorInfo.dwFlags & 1) != 0; // MONITORINFOF_PRIMARY = 1
            let idx = list.len();
            list.push(MonitorInfo {
                index: idx,
                name,
                rect: Rect::from_ltrb(r.left, r.top, r.right, r.bottom),
                work_area: Rect::from_ltrb(w.left, w.top, w.right, w.bottom),
                dpi_x,
                dpi_y,
                scale_factor: dpi_x as f32 / 96.0,
                is_primary,
            });
        }
        BOOL(1)
    }

    unsafe {
        let _ = EnumDisplayMonitors(
            HDC::default(),
            None,
            Some(enum_proc),
            LPARAM(&mut monitors as *mut _ as isize),
        );
    }

    // Keep primary monitor at index 0 for predictable ergonomics.
    monitors.sort_by_key(|m| (!m.is_primary, m.rect.x, m.rect.y));
    for (i, m) in monitors.iter_mut().enumerate() {
        m.index = i;
    }
    monitors
}

pub fn get_window_title(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let written = GetWindowTextW(hwnd, &mut buf);
        String::from_utf16_lossy(&buf[..written as usize])
    }
}

pub fn get_window_class(hwnd: HWND) -> String {
    unsafe {
        let mut buf = [0u16; 256];
        let written = GetClassNameW(hwnd, &mut buf);
        String::from_utf16_lossy(&buf[..written as usize])
    }
}

pub fn get_process_name(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let name = if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
        {
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string()
        } else {
            String::new()
        };
        let _ = CloseHandle(handle);
        name
    }
}

/// Returns the true visible window bounds (without invisible DWM drop-shadow borders).
pub fn get_visible_window_rect(hwnd: HWND) -> Rect {
    unsafe {
        let mut rect = RECT::default();
        let hr = DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            &mut rect as *mut _ as *mut c_void,
            size_of::<RECT>() as u32,
        );
        if hr.is_err() {
            let _ = GetWindowRect(hwnd, &mut rect);
        }
        Rect::from_ltrb(rect.left, rect.top, rect.right, rect.bottom)
    }
}

pub fn get_window_client_rect_screen(hwnd: HWND) -> Rect {
    unsafe {
        let mut rc = RECT::default();
        if GetClientRect(hwnd, &mut rc).is_err() {
            return Rect::default();
        }
        let mut tl = POINT {
            x: rc.left,
            y: rc.top,
        };
        let mut br = POINT {
            x: rc.right,
            y: rc.bottom,
        };
        let _ = ClientToScreen(hwnd, &mut tl);
        let _ = ClientToScreen(hwnd, &mut br);
        Rect::from_ltrb(tl.x, tl.y, br.x, br.y)
    }
}

pub fn is_window_cloaked(hwnd: HWND) -> bool {
    unsafe {
        let mut cloaked: u32 = 0;
        if DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            &mut cloaked as *mut _ as *mut c_void,
            size_of::<u32>() as u32,
        )
        .is_ok()
        {
            cloaked != 0
        } else {
            false
        }
    }
}

pub fn inspect_hwnd(hwnd: HWND, fg_hwnd: HWND, z_order: usize) -> Option<WindowInfo> {
    unsafe {
        if hwnd.0.is_null() || !IsWindow(hwnd).as_bool() {
            return None;
        }
        let is_visible = IsWindowVisible(hwnd).as_bool();
        let mut pid = 0u32;
        let thread_id = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let title = get_window_title(hwnd);
        let class_name = get_window_class(hwnd);
        let rect = get_visible_window_rect(hwnd);
        let client_rect = get_window_client_rect_screen(hwnd);
        let process_name = get_process_name(pid);
        let is_minimized = IsIconic(hwnd).as_bool();
        let is_maximized = IsZoomed(hwnd).as_bool();
        let is_hung = IsHungAppWindow(hwnd).as_bool();
        let is_elevated = is_process_elevated(pid);

        Some(WindowInfo {
            hwnd: hwnd.0 as u64,
            title,
            class_name,
            pid,
            thread_id,
            process_name,
            rect,
            client_rect,
            is_visible,
            is_minimized,
            is_maximized,
            is_foreground: hwnd == fg_hwnd,
            is_hung,
            is_elevated,
            z_order,
        })
    }
}

/// Enumerates visible, non-cloaked top-level windows in exact Z-order (front-to-back).
pub fn list_windows() -> Vec<WindowInfo> {
    init_dpi_awareness();
    let fg = unsafe { GetForegroundWindow() };

    struct Ctx {
        fg: HWND,
        out: Vec<WindowInfo>,
    }
    let mut ctx = Ctx {
        fg,
        out: Vec::with_capacity(32),
    };

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = unsafe { &mut *(lparam.0 as *mut Ctx) };
        if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
            return BOOL(1);
        }
        if is_window_cloaked(hwnd) {
            return BOOL(1);
        }
        let z = ctx.out.len();
        if let Some(info) = inspect_hwnd(hwnd, ctx.fg, z) {
            // Filter out zero-area invisible helper windows unless they are minimized with a title.
            if (!info.rect.is_empty() && (!info.title.is_empty() || info.is_foreground))
                || (info.is_minimized && !info.title.is_empty())
            {
                ctx.out.push(info);
            }
        }
        BOOL(1)
    }

    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut ctx as *mut _ as isize));
    }
    ctx.out
}

pub fn get_foreground_window() -> Option<WindowInfo> {
    init_dpi_awareness();
    let fg = unsafe { GetForegroundWindow() };
    inspect_hwnd(fg, fg, 0)
}

pub fn get_window_by_hwnd(hwnd_raw: u64) -> Option<WindowInfo> {
    init_dpi_awareness();
    let fg = unsafe { GetForegroundWindow() };
    let hwnd = HWND(hwnd_raw as *mut c_void);
    inspect_hwnd(hwnd, fg, 0)
}

pub fn find_window_by_title(query: &str) -> Option<WindowInfo> {
    let q = query.to_ascii_lowercase();
    list_windows()
        .into_iter()
        .find(|w| w.title.to_ascii_lowercase().contains(&q))
}

pub fn find_window_by_process(name: &str) -> Option<WindowInfo> {
    let q = name.to_ascii_lowercase();
    list_windows()
        .into_iter()
        .find(|w| w.process_name.to_ascii_lowercase().contains(&q))
}

/// Returns the current cursor position, visibility, active text caret rect, and focused child HWND.
pub fn get_cursor_state() -> CursorState {
    init_dpi_awareness();
    unsafe {
        let mut ci = CURSORINFO {
            cbSize: size_of::<CURSORINFO>() as u32,
            ..Default::default()
        };
        let (pos, visible) = if GetCursorInfo(&mut ci).is_ok() {
            (
                Point::new(ci.ptScreenPos.x, ci.ptScreenPos.y),
                (ci.flags.0 & CURSOR_SHOWING.0) != 0,
            )
        } else {
            (Point::default(), true)
        };

        let fg = GetForegroundWindow();
        let tid = if !fg.0.is_null() {
            GetWindowThreadProcessId(fg, None)
        } else {
            0
        };

        let mut caret_rect = None;
        let mut focused_hwnd = None;
        let mut capture_hwnd = None;
        let mut in_menu_mode = false;
        let mut in_movesize = false;
        if tid != 0 {
            let mut gti = GUITHREADINFO {
                cbSize: size_of::<GUITHREADINFO>() as u32,
                ..Default::default()
            };
            if GetGUIThreadInfo(tid, &mut gti).is_ok() {
                if !gti.hwndFocus.0.is_null() {
                    focused_hwnd = Some(gti.hwndFocus.0 as u64);
                }
                if !gti.hwndCapture.0.is_null() {
                    capture_hwnd = Some(gti.hwndCapture.0 as u64);
                }
                in_menu_mode =
                    (gti.flags.0 & (GUI_INMENUMODE.0 | GUI_POPUPMENUMODE.0)) != 0;
                in_movesize = (gti.flags.0 & GUI_INMOVESIZE.0) != 0;
                if !gti.hwndCaret.0.is_null()
                    && (gti.rcCaret.right > gti.rcCaret.left
                        || gti.rcCaret.bottom > gti.rcCaret.top)
                {
                    let mut tl = POINT {
                        x: gti.rcCaret.left,
                        y: gti.rcCaret.top,
                    };
                    let mut br = POINT {
                        x: gti.rcCaret.right,
                        y: gti.rcCaret.bottom,
                    };
                    let _ = ClientToScreen(gti.hwndCaret, &mut tl);
                    let _ = ClientToScreen(gti.hwndCaret, &mut br);
                    caret_rect = Some(Rect::from_ltrb(
                        tl.x,
                        tl.y,
                        br.x.max(tl.x + 1),
                        br.y.max(tl.y + 1),
                    ));
                }
            }
        }

        let mut clip_rect = None;
        let mut crc = RECT::default();
        if GetClipCursor(&mut crc).is_ok() {
            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            let cw = crc.right - crc.left;
            let ch = crc.bottom - crc.top;
            if vw > 0
                && vh > 0
                && cw > 0
                && ch > 0
                && (cw < vw - 2 || ch < vh - 2 || crc.left > vx + 1 || crc.top > vy + 1)
            {
                clip_rect = Some(Rect::from_ltrb(crc.left, crc.top, crc.right, crc.bottom));
            }
        }

        CursorState {
            pos,
            visible,
            caret_rect,
            focused_hwnd,
            capture_hwnd,
            clip_rect,
            in_menu_mode,
            in_movesize,
        }
    }
}

/// Ultra-fast `(hwnd, pid)` foreground query (~2 microseconds, zero DWM/OpenProcess/token syscalls!).
pub fn fast_foreground_hwnd_pid() -> Option<(u64, u32)> {
    unsafe {
        let fg = GetForegroundWindow();
        if fg.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(fg, Some(&mut pid));
        Some((fg.0 as u64, pid))
    }
}

/// Rich fast window authorization identity supporting owned child dialogs (`GA_ROOTOWNER`)
/// and same-thread native transient popups (`#32768` context menus and `ComboLBox` dropdowns).
#[derive(Debug, Clone)]
pub struct WindowAuthInfo {
    pub root_hwnd: u64,
    pub root_owner_hwnd: u64,
    pub pid: u32,
    pub thread_id: u32,
    pub is_transient_popup: bool,
}

pub fn is_transient_popup_window_hwnd(hwnd_raw: u64) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    is_transient_popup_hwnd(HWND(hwnd_raw as *mut c_void))
}

fn is_transient_popup_hwnd(hwnd: HWND) -> bool {
    let mut buf = [0u16; 32];
    let n = unsafe { GetClassNameW(hwnd, &mut buf) };
    if n <= 0 {
        return false;
    }
    let slice = &buf[..n as usize];
    eq_u16_ascii_case(slice, b"#32768")
        || eq_u16_ascii_case(slice, b"ComboLBox")
        || eq_u16_ascii_case(slice, b"tooltips_class32")
        || eq_u16_ascii_case(slice, b"CubitTooltipPopupClass")
}

fn eq_u16_ascii_case(u: &[u16], ascii: &[u8]) -> bool {
    if u.len() != ascii.len() {
        return false;
    }
    u.iter()
        .zip(ascii.iter())
        .all(|(&c, &a)| c <= 0x7F && (c as u8).eq_ignore_ascii_case(&a))
}

pub fn hwnd_thread_id(hwnd_raw: u64) -> u32 {
    if hwnd_raw == 0 {
        return 0;
    }
    let h = HWND(hwnd_raw as *mut c_void);
    unsafe {
        if !IsWindow(h).as_bool() {
            return 0;
        }
        GetWindowThreadProcessId(h, None)
    }
}

pub fn auth_info_for_hwnd(hwnd_raw: u64) -> Option<WindowAuthInfo> {
    if hwnd_raw == 0 {
        return None;
    }
    unsafe {
        let h = HWND(hwnd_raw as *mut c_void);
        if !IsWindow(h).as_bool() {
            return None;
        }
        let root = GetAncestor(h, GA_ROOT);
        let target = if root.0.is_null() { h } else { root };
        // Walk both `GW_OWNER` (covers owned `WS_OVERLAPPEDWINDOW` dialogs where `GetParent` returns NULL!)
        // and `GA_ROOTOWNER` (`WS_POPUP` chains) to find the true ultimate owner window.
        let mut cur_owner = target;
        for _ in 0..8 {
            if let Ok(ow) = GetWindow(cur_owner, GW_OWNER) {
                if !ow.0.is_null() && IsWindow(ow).as_bool() {
                    let ow_root = GetAncestor(ow, GA_ROOT);
                    let next = if ow_root.0.is_null() { ow } else { ow_root };
                    if next == cur_owner {
                        break;
                    }
                    cur_owner = next;
                    continue;
                }
            }
            let anc = GetAncestor(cur_owner, GA_ROOTOWNER);
            if !anc.0.is_null() && anc != cur_owner {
                cur_owner = anc;
                continue;
            }
            break;
        }
        let root_owner_hwnd = cur_owner.0 as u64;
        let mut pid = 0u32;
        let thread_id = GetWindowThreadProcessId(target, Some(&mut pid));
        Some(WindowAuthInfo {
            root_hwnd: target.0 as u64,
            root_owner_hwnd,
            pid,
            thread_id,
            is_transient_popup: is_transient_popup_hwnd(target),
        })
    }
}

pub fn auth_info_at_point(pt: Point) -> Option<WindowAuthInfo> {
    unsafe {
        let h = WindowFromPoint(POINT { x: pt.x, y: pt.y });
        if h.0.is_null() {
            return None;
        }
        auth_info_for_hwnd(h.0 as u64)
    }
}

/// Ultra-fast `(root_hwnd, pid)` lookup at screen point `pt` without fetching title unless needed.
pub fn fast_top_window_hwnd_pid_at_point(pt: Point) -> Option<(u64, u32)> {
    unsafe {
        let h = WindowFromPoint(POINT { x: pt.x, y: pt.y });
        if h.0.is_null() {
            return None;
        }
        let root = GetAncestor(h, GA_ROOT);
        let target = if root.0.is_null() { h } else { root };
        let mut pid = 0u32;
        GetWindowThreadProcessId(target, Some(&mut pid));
        Some((target.0 as u64, pid))
    }
}

/// Identifies the top-level window currently visible at physical screen point `pt` (for occlusion checks).
pub fn top_window_at_point(pt: Point) -> Option<(u64, String)> {
    top_window_identity_at_point(pt).map(|(h, _pid, t)| (h, t))
}

/// Identifies `(root_hwnd, pid, title)` of the top-most visible window under screen point `pt`.
pub fn top_window_identity_at_point(pt: Point) -> Option<(u64, u32, String)> {
    init_dpi_awareness();
    unsafe {
        let h = WindowFromPoint(POINT { x: pt.x, y: pt.y });
        if h.0.is_null() {
            return None;
        }
        let root = GetAncestor(h, GA_ROOT);
        let target = if root.0.is_null() { h } else { root };
        let mut pid = 0u32;
        GetWindowThreadProcessId(target, Some(&mut pid));
        Some((target.0 as u64, pid, get_window_title(target)))
    }
}

/// Resolves any child or top-level HWND to its `(root_hwnd, pid, title)`.
pub fn window_root_identity(hwnd_raw: u64) -> Option<(u64, u32, String)> {
    if hwnd_raw == 0 {
        return None;
    }
    unsafe {
        let h = HWND(hwnd_raw as *mut c_void);
        if !IsWindow(h).as_bool() {
            return None;
        }
        let root = GetAncestor(h, GA_ROOT);
        let target = if root.0.is_null() { h } else { root };
        let mut pid = 0u32;
        GetWindowThreadProcessId(target, Some(&mut pid));
        Some((target.0 as u64, pid, get_window_title(target)))
    }
}

/// Checks whether a window's UI thread actively processes messages right now via `WM_NULL`.
/// Returns `true` within microseconds if responsive, `false` if frozen/janking past `timeout_ms`.
pub fn is_window_responsive(hwnd_raw: u64, timeout_ms: u32) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        if !IsWindow(hwnd).as_bool() {
            return false;
        }
        let mut out = 0usize;
        let ok = SendMessageTimeoutW(
            hwnd,
            WM_NULL,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            timeout_ms.max(5),
            Some(&mut out),
        );
        ok.0 != 0
    }
}

pub fn is_window_minimized(hwnd_raw: u64) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    unsafe { IsIconic(HWND(hwnd_raw as *mut c_void)).as_bool() }
}

/// Converts client-relative `(rx, ry)` of `hwnd_raw` into live physical screen coordinates (~1us).
pub fn client_point_to_screen(hwnd_raw: u64, rx: i32, ry: i32) -> Result<Point> {
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        if !IsWindow(hwnd).as_bool() {
            return Err(anyhow!("Window HWND 0x{:X} no longer exists", hwnd_raw));
        }
        if IsIconic(hwnd).as_bool() {
            return Err(anyhow!("Window HWND 0x{:X} is minimized", hwnd_raw));
        }
        let mut pt = POINT { x: rx, y: ry };
        if !ClientToScreen(hwnd, &mut pt).as_bool() {
            return Err(anyhow!("ClientToScreen failed for HWND 0x{:X}", hwnd_raw));
        }
        Ok(Point::new(pt.x, pt.y))
    }
}

/// Brings the given window HWND to the foreground safely (without cross-process
/// `AttachThreadInput`, which can deadlock input queues across processes).
pub fn focus_window_hwnd(hwnd_raw: u64) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        if !IsWindow(hwnd).as_bool() {
            return Err(anyhow!("Invalid window HWND 0x{:X}", hwnd_raw));
        }
        let was_topmost = (GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST.0) != 0;
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        // When Windows Foreground Lock prevents a background daemon from raising a window via
        // SetForegroundWindow, briefly toggling TOPMOST -> NOTOPMOST brings a normal window to the
        // top cleanly without AttachThreadInput deadlock risks (preserving existing TOPMOST windows).
        if GetForegroundWindow() != hwnd {
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
            if !was_topmost {
                let _ = SetWindowPos(
                    hwnd,
                    HWND_NOTOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }
    Ok(())
}

/// Raises a transient popup (`ComboLBox`, `#32768`, tooltip) above its parent/topmost windows
/// without activating it or stealing keyboard/mouse capture from its owning window.
pub fn raise_popup_noactivate(hwnd_raw: u64) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        if IsWindow(hwnd).as_bool() && IsWindowVisible(hwnd).as_bool() {
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}
