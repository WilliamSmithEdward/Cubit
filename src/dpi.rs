use crate::types::{Point, Rect};
use std::sync::Once;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateWaitableTimerExW, INFINITE, SetWaitableTimerEx,
    WaitForSingleObject,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

const TIMER_ALL_ACCESS: u32 = 0x001F_0003;

/// High-resolution Windows sleep using `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` (~0.5ms precision
/// instead of Windows's default 15.6ms `std::thread::sleep` quantization) with sub-ms spin finish.
pub fn precise_sleep(dur: Duration) {
    if dur.is_zero() {
        return;
    }
    let target = Instant::now() + dur;
    if dur >= Duration::from_millis(2) {
        let timer_dur = dur - Duration::from_micros(500);
        let hns = -((timer_dur.as_nanos() / 100) as i64).max(1);
        unsafe {
            if let Ok(timer) = CreateWaitableTimerExW(
                None,
                None,
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            ) {
                if SetWaitableTimerEx(timer, &hns, 0, None, None, None, 0).is_ok() {
                    let _ = WaitForSingleObject(timer, INFINITE);
                }
                let _ = CloseHandle(timer);
            } else {
                std::thread::sleep(dur);
                return;
            }
        }
    }
    while Instant::now() < target {
        std::hint::spin_loop();
    }
}

static DPI_INIT: Once = Once::new();

/// Enables Per-Monitor DPI Awareness v2 so all coordinates (Win32, DWM, DXGI, UIA, SendInput)
/// share a single exact physical pixel coordinate space across multi-monitor DPI configurations.
pub fn init_dpi_awareness() {
    DPI_INIT.call_once(|| unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    });
}

/// Returns the bounding rectangle of the entire virtual desktop across all monitors in physical pixels.
pub fn virtual_desktop_rect() -> Rect {
    init_dpi_awareness();
    unsafe {
        let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        Rect::new(x, y, w.max(1), h.max(1))
    }
}

/// Converts a physical screen coordinate `(x, y)` into the normalized `[0, 65535]` coordinate
/// space expected by `SendInput` with `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`.
///
/// Uses pixel-center rounding so multi-monitor setups (including negative monitor origins)
/// hit the exact target pixel without off-by-one drift.
pub fn to_virtual_desktop_normalized(pt: Point) -> (i32, i32) {
    let vd = virtual_desktop_rect();
    let nx = normalize_axis(pt.x, vd.x, vd.width);
    let ny = normalize_axis(pt.y, vd.y, vd.height);
    (nx, ny)
}

#[inline]
fn normalize_axis(coord: i32, origin: i32, span: i32) -> i32 {
    if span <= 1 {
        return 0;
    }
    let rel = (coord - origin).clamp(0, span - 1) as f64;
    // Map pixel center (rel + 0.5) across [0, span) into [0, 65535].
    let scaled = ((rel + 0.5) * 65535.0 / (span as f64)).round() as i32;
    scaled.clamp(0, 65535)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_axis_endpoints() {
        assert_eq!(normalize_axis(0, 0, 1920), 17);
        assert_eq!(normalize_axis(1919, 0, 1920), 65518);
        assert_eq!(normalize_axis(-1920, -1920, 3840), 9);
        assert_eq!(normalize_axis(1919, -1920, 3840), 65526);
    }
}
