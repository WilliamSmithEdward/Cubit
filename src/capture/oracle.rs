use crate::capture::encode::RawFrame;
use crate::types::{AxTreeSnapshot, CursorState, Rect, VisualAnomaly, WindowInfo};
use std::ffi::c_void;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GW_OWNER, GWL_EXSTYLE, GWL_STYLE, GetWindow, GetWindowLongW, IsIconic, IsWindowVisible,
    WS_EX_TOPMOST, WS_POPUP,
};

/// Ultra-fast (~3-10us) strided pixel-uniformity probe on a captured BGRA surface.
/// Detects blank/unpainted surfaces (e.g., dead white/black WebView2 renderer, GPU reset,
/// or swallowed `WM_PAINT`) where the interior client area is >= 98.5% uniform solid color.
pub fn analyze_surface_blankness(
    frame: &RawFrame,
    hwnd: u64,
    pid: u32,
    title: &str,
    surface_rect: Rect,
) -> Option<VisualAnomaly> {
    let Some(inter) = surface_rect.intersect(frame.rect) else {
        return None;
    };
    // Require a meaningful surface area and inset past window borders/title bars.
    if inter.width < 110 || inter.height < 85 {
        return None;
    }
    let inset_x = (inter.width / 10).clamp(12, 24);
    let inset_top = (inter.height / 5).clamp(32, 46).min(inter.height - 20);
    let inset_bot = (inter.height / 12).clamp(10, 20);

    let x0 = (inter.x - frame.rect.x + inset_x).max(0) as u32;
    let y0 = (inter.y - frame.rect.y + inset_top).max(0) as u32;
    let x1 = (inter.right() - frame.rect.x - inset_x)
        .min(frame.width as i32)
        .max(0) as u32;
    let y1 = (inter.bottom() - frame.rect.y - inset_bot)
        .min(frame.height as i32)
        .max(0) as u32;

    if x1 <= x0 + 24 || y1 <= y0 + 20 {
        return None;
    }

    let cols = 20u32;
    let rows = 16u32;
    let step_x = ((x1 - x0) / cols).max(1);
    let step_y = ((y1 - y0) / rows).max(1);

    let mut samples: Vec<(u8, u8, u8)> = Vec::with_capacity((cols * rows) as usize);
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            let idx = ((y * frame.width + x) * 4) as usize;
            if idx + 2 < frame.bgra.len() {
                samples.push((frame.bgra[idx + 2], frame.bgra[idx + 1], frame.bgra[idx]));
            }
            x += step_x;
        }
        y += step_y;
    }
    if samples.len() < 48 {
        return None;
    }

    let ref_c = samples[samples.len() / 2];
    let near_same = samples
        .iter()
        .filter(|&&(r, g, b)| {
            (r as i32 - ref_c.0 as i32).abs() <= 4
                && (g as i32 - ref_c.1 as i32).abs() <= 4
                && (b as i32 - ref_c.2 as i32).abs() <= 4
        })
        .count();

    let ratio = (near_same as f32) / (samples.len() as f32);
    if ratio >= 0.985 {
        let hex = format!("#{:02X}{:02X}{:02X}", ref_c.0, ref_c.1, ref_c.2);
        return Some(VisualAnomaly {
            kind: "blank_surface".into(),
            severity: "warning".into(),
            hwnd,
            pid,
            rect: surface_rect,
            details: format!(
                "Surface \"{}\" appears uniformly blank/unpainted ({} across {:.1}% of interior samples; possible dead WebView2 renderer or stalled WM_PAINT)",
                title,
                hex,
                ratio * 100.0
            ),
        });
    }
    None
}

/// Checks composited child islands (`Chrome_RenderWidgetHostHWND`, `Chrome_WidgetWin_0`,
/// `CubitBlankSurfaceClass`, etc.) inside a window's frame for solid blank/dead renderers.
pub fn audit_snapshot_surfaces(
    frame: &RawFrame,
    win: &WindowInfo,
    snap: &AxTreeSnapshot,
) -> Vec<VisualAnomaly> {
    let mut out = Vec::new();
    let mut checked_child = false;
    for n in &snap.nodes {
        if n.depth == 0 || n.rect.is_empty() || n.is_offscreen {
            continue;
        }
        let cls = n.class_name.to_ascii_lowercase();
        let is_surface = cls.starts_with("chrome_renderwidgethosthwnd")
            || cls.starts_with("chrome_widgetwin_")
            || cls.contains("blanksurface")
            || cls.contains("webview")
            || cls.contains("d3d");
        if is_surface && n.rect.width >= 110 && n.rect.height >= 85 {
            checked_child = true;
            // Use smaller top inset for child renderer surfaces (no OS title bar!).
            let padded_rect = Rect::new(n.rect.x, n.rect.y - 24, n.rect.width, n.rect.height + 24);
            if let Some(mut anom) =
                analyze_surface_blankness(frame, n.hwnd, win.pid, &format!("{} [{}]", win.title, n.class_name), padded_rect)
            {
                anom.rect = n.rect;
                out.push(anom);
            }
        }
    }
    if !checked_child {
        if let Some(anom) = analyze_surface_blankness(frame, win.hwnd, win.pid, &win.title, win.rect) {
            out.push(anom);
        }
    }
    out
}

/// Detects orphaned topmost floating overlays/compasses/popups left visible on screen while
/// zero mouse buttons are physically held or while their owner window is minimized/hidden.
pub fn detect_orphaned_overlays(
    windows: &[WindowInfo],
    cursor: &CursorState,
) -> Vec<VisualAnomaly> {
    let any_mouse_down = unsafe {
        (GetAsyncKeyState(VK_LBUTTON.0 as i32) as u16 & 0x8000) != 0
            || (GetAsyncKeyState(VK_RBUTTON.0 as i32) as u16 & 0x8000) != 0
            || (GetAsyncKeyState(VK_MBUTTON.0 as i32) as u16 & 0x8000) != 0
    };
    let mut out = Vec::new();
    for w in windows {
        if w.is_minimized || w.rect.is_empty() {
            continue;
        }
        let hwnd = HWND(w.hwnd as *mut c_void);
        let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
        let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
        let is_popup_topmost = (style & WS_POPUP.0) != 0 && (ex_style & WS_EX_TOPMOST.0) != 0;
        if !is_popup_topmost {
            continue;
        }

        let lower_title = w.title.to_ascii_lowercase();
        let lower_cls = w.class_name.to_ascii_lowercase();

        // 1. Drag-only overlay / docking compass still visible with NO mouse buttons held and NO active capture!
        let looks_drag_overlay = lower_title.contains("compass")
            || lower_title.contains("drag")
            || lower_cls.contains("compass")
            || lower_cls.contains("orphanoverlay");
        if looks_drag_overlay && !any_mouse_down && cursor.capture_hwnd.is_none() {
            out.push(VisualAnomaly {
                kind: "orphaned_overlay".into(),
                severity: "warning".into(),
                hwnd: w.hwnd,
                pid: w.pid,
                rect: w.rect,
                details: format!(
                    "Topmost overlay 0x{:X} \"{}\" [{}] remains visible while no mouse button is held and no window holds SetCapture",
                    w.hwnd, w.title, w.class_name
                ),
            });
            continue;
        }

        // 2. Topmost popup whose owner window is minimized or invisible!
        if let Ok(owner) = unsafe { GetWindow(hwnd, GW_OWNER) } {
            if !owner.0.is_null() {
                let owner_min = unsafe { IsIconic(owner) }.as_bool();
                let owner_vis = unsafe { IsWindowVisible(owner) }.as_bool();
                if owner_min || !owner_vis {
                    out.push(VisualAnomaly {
                        kind: "orphaned_overlay".into(),
                        severity: "warning".into(),
                        hwnd: w.hwnd,
                        pid: w.pid,
                        rect: w.rect,
                        details: format!(
                            "Topmost popup 0x{:X} \"{}\" remains visible while its owner HWND 0x{:X} is minimized={} visible={}",
                            w.hwnd, w.title, owner.0 as u64, owner_min, owner_vis
                        ),
                    });
                }
            }
        }
    }
    out
}
