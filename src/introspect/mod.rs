pub mod events;
pub mod forensics;
pub mod ocr;
pub mod uia;
pub mod visual_controls;
pub mod win32_fast;
pub mod windows;

use crate::dpi::virtual_desktop_rect;
use crate::introspect::uia::UiaClient;
use crate::introspect::windows::{
    find_window_by_process, find_window_by_title, get_foreground_window, get_window_by_hwnd,
    list_monitors,
};
use crate::types::{ObserveTarget, Rect, WindowInfo};
use anyhow::{Result, anyhow};

#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub capture_rect: Rect,
    pub target_window: Option<WindowInfo>,
    pub target_hwnd: u64,
}

/// Resolves any `ObserveTarget` (foreground, desktop, monitor, hwnd, title, process, @eN ref, rect)
/// into an exact physical-pixel capture rectangle and optional window metadata.
pub fn resolve_observe_target(target: &ObserveTarget, uia: &UiaClient) -> Result<ResolvedTarget> {
    let vd = virtual_desktop_rect();
    match target {
        ObserveTarget::Foreground => {
            if let Some(win) = get_foreground_window() {
                if !win.rect.is_empty() && !win.is_minimized {
                    let rect = win.rect.intersect(vd).unwrap_or(win.rect);
                    let hwnd = win.hwnd;
                    return Ok(ResolvedTarget {
                        capture_rect: rect,
                        target_window: Some(win),
                        target_hwnd: hwnd,
                    });
                }
            }
            Ok(ResolvedTarget {
                capture_rect: vd,
                target_window: None,
                target_hwnd: 0,
            })
        }
        ObserveTarget::Desktop => Ok(ResolvedTarget {
            capture_rect: vd,
            target_window: get_foreground_window(),
            target_hwnd: get_foreground_window().map(|w| w.hwnd).unwrap_or(0),
        }),
        ObserveTarget::Monitor { index } => {
            let monitors = list_monitors();
            let mon = monitors
                .get(*index)
                .ok_or_else(|| anyhow!("Monitor index {} out of range (found {})", index, monitors.len()))?;
            let fg = get_foreground_window();
            Ok(ResolvedTarget {
                capture_rect: mon.rect,
                target_hwnd: fg.as_ref().map(|w| w.hwnd).unwrap_or(0),
                target_window: fg,
            })
        }
        ObserveTarget::WindowHwnd { hwnd } => {
            let win = get_window_by_hwnd(*hwnd)
                .ok_or_else(|| anyhow!("Window HWND 0x{:X} not found", hwnd))?;
            if win.rect.is_empty() {
                return Err(anyhow!("Window 0x{:X} has empty bounds (possibly minimized)", hwnd));
            }
            Ok(ResolvedTarget {
                capture_rect: win.rect,
                target_hwnd: win.hwnd,
                target_window: Some(win),
            })
        }
        ObserveTarget::WindowTitle { query } => {
            let win = find_window_by_title(query)
                .ok_or_else(|| anyhow!("No visible window matching title '{}'", query))?;
            if win.rect.is_empty() {
                return Err(anyhow!("Window '{}' has empty bounds (possibly minimized)", win.title));
            }
            Ok(ResolvedTarget {
                capture_rect: win.rect,
                target_hwnd: win.hwnd,
                target_window: Some(win),
            })
        }
        ObserveTarget::ProcessName { name } => {
            let win = find_window_by_process(name)
                .ok_or_else(|| anyhow!("No visible window for process '{}'", name))?;
            if win.rect.is_empty() {
                return Err(anyhow!("Window for '{}' has empty bounds (possibly minimized)", win.process_name));
            }
            Ok(ResolvedTarget {
                capture_rect: win.rect,
                target_hwnd: win.hwnd,
                target_window: Some(win),
            })
        }
        ObserveTarget::ElementRef { ref_id, padding } => {
            let resolved = uia.resolve_ref(ref_id, 500)?;
            let padded = resolved.rect.pad(*padding);
            let rect = padded.intersect(vd).unwrap_or(resolved.rect);
            let win = if resolved.hwnd != 0 {
                get_window_by_hwnd(resolved.hwnd)
            } else {
                get_foreground_window()
            };
            Ok(ResolvedTarget {
                capture_rect: rect,
                target_hwnd: win.as_ref().map(|w| w.hwnd).unwrap_or(resolved.hwnd),
                target_window: win,
            })
        }
        ObserveTarget::Rect { rect } => {
            let clipped = rect.intersect(vd).unwrap_or(*rect);
            if clipped.is_empty() {
                return Err(anyhow!("Requested capture rect {:?} is empty or off-desktop", rect));
            }
            let fg = get_foreground_window();
            Ok(ResolvedTarget {
                capture_rect: clipped,
                target_hwnd: fg.as_ref().map(|w| w.hwnd).unwrap_or(0),
                target_window: fg,
            })
        }
    }
}
