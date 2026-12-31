use crate::dpi::init_dpi_awareness;
use crate::types::Rect;
use anyhow::{Result, anyhow};
use std::ffi::c_void;
use std::mem::size_of;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleBitmap,
    CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC,
    SRCCOPY, SelectObject,
};
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};

// Note: PW_RENDERFULLCONTENT = 0x00000002 (works for DWM / DirectComposition / Chromium / UWP windows).
const PW_RENDERFULLCONTENT_FLAG: u32 = 0x0000_0002;

/// Captures any virtual-desktop screen rectangle into a tight top-down BGRA buffer via GDI BitBlt.
pub fn capture_rect_gdi(rect: Rect) -> Result<Vec<u8>> {
    init_dpi_awareness();
    if rect.is_empty() {
        return Err(anyhow!("Cannot capture empty rectangle"));
    }

    let w = rect.width;
    let h = rect.height;

    unsafe {
        let screen_dc = GetDC(HWND::default());
        if screen_dc.is_invalid() {
            return Err(anyhow!("GetDC(NULL) failed"));
        }

        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.is_invalid() {
            ReleaseDC(HWND::default(), screen_dc);
            return Err(anyhow!("CreateCompatibleDC failed"));
        }

        let bmp = CreateCompatibleBitmap(screen_dc, w, h);
        if bmp.is_invalid() {
            let _ = DeleteDC(mem_dc);
            ReleaseDC(HWND::default(), screen_dc);
            return Err(anyhow!("CreateCompatibleBitmap failed"));
        }

        let old_obj = SelectObject(mem_dc, bmp);
        let blt_ok = BitBlt(
            mem_dc,
            0,
            0,
            w,
            h,
            screen_dc,
            rect.x,
            rect.y,
            SRCCOPY | CAPTUREBLT,
        );

        let result = if blt_ok.is_ok() {
            read_dib_bgra(mem_dc, bmp, w, h)
        } else {
            Err(anyhow!("BitBlt failed for rect {:?}", rect))
        };

        SelectObject(mem_dc, old_obj);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        ReleaseDC(HWND::default(), screen_dc);

        result
    }
}

/// Captures a specific application window directly via `PrintWindow(PW_RENDERFULLCONTENT)`,
/// allowing capture even when the window is partially or fully occluded by other windows.
pub fn capture_window_print(hwnd_raw: u64, window_rect: Rect) -> Result<Vec<u8>> {
    init_dpi_awareness();
    if window_rect.is_empty() {
        return Err(anyhow!("Cannot PrintWindow an empty rect"));
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let w = window_rect.width;
    let h = window_rect.height;

    unsafe {
        let screen_dc = GetDC(HWND::default());
        if screen_dc.is_invalid() {
            return Err(anyhow!("GetDC(NULL) failed"));
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.is_invalid() {
            ReleaseDC(HWND::default(), screen_dc);
            return Err(anyhow!("CreateCompatibleDC failed"));
        }
        let bmp = CreateCompatibleBitmap(screen_dc, w, h);
        if bmp.is_invalid() {
            let _ = DeleteDC(mem_dc);
            ReleaseDC(HWND::default(), screen_dc);
            return Err(anyhow!("CreateCompatibleBitmap failed"));
        }
        let old_obj = SelectObject(mem_dc, bmp);

        let ok = PrintWindow(hwnd, mem_dc, PRINT_WINDOW_FLAGS(PW_RENDERFULLCONTENT_FLAG)).as_bool()
            || PrintWindow(hwnd, mem_dc, PRINT_WINDOW_FLAGS(0)).as_bool();

        let result = if ok {
            read_dib_bgra(mem_dc, bmp, w, h)
        } else {
            Err(anyhow!("PrintWindow failed for hwnd 0x{:X}", hwnd_raw))
        };

        SelectObject(mem_dc, old_obj);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        ReleaseDC(HWND::default(), screen_dc);

        result
    }
}

unsafe fn read_dib_bgra(
    hdc: windows::Win32::Graphics::Gdi::HDC,
    bmp: windows::Win32::Graphics::Gdi::HBITMAP,
    w: i32,
    h: i32,
) -> Result<Vec<u8>> {
    let mut bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            // Negative height requests a top-down DIB so rows are already in display order.
            biHeight: -h,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [Default::default()],
    };

    let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
    let lines = unsafe {
        GetDIBits(
            hdc,
            bmp,
            0,
            h as u32,
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if lines == 0 {
        return Err(anyhow!("GetDIBits failed"));
    }
    Ok(buf)
}
