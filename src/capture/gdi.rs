use crate::dpi::init_dpi_awareness;
use crate::types::Rect;
use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use std::sync::OnceLock;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleDC, CreateDIBSection,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, HBITMAP, HDC, HGDIOBJ, ReleaseDC, SRCCOPY,
    SelectObject,
};
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};

// Note: PW_RENDERFULLCONTENT = 0x00000002 (works for DWM / DirectComposition / Chromium / UWP windows).
const PW_RENDERFULLCONTENT_FLAG: u32 = 0x0000_0002;

/// Persistent reusable top-down 32-bit BGRA `CreateDIBSection` surface.
/// Eliminates per-call `CreateCompatibleDC` + `CreateCompatibleBitmap` + `GetDIBits` kernel copies
/// and zero-fill allocations on high-frequency `PrintWindow` / GDI capture loops.
struct ReusableDib {
    mem_dc: HDC,
    bmp: HBITMAP,
    old_obj: HGDIOBJ,
    bits: *mut u8,
    w: i32,
    h: i32,
}

unsafe impl Send for ReusableDib {}

impl ReusableDib {
    fn ensure_size(slot: &mut Option<Self>, w: i32, h: i32) -> Result<&mut Self> {
        let needs_recreate = match slot.as_ref() {
            Some(cur) => cur.w != w || cur.h != h || cur.bits.is_null(),
            None => true,
        };
        if needs_recreate {
            *slot = None;
            let created = unsafe { Self::create(w, h)? };
            *slot = Some(created);
        }
        Ok(slot.as_mut().unwrap())
    }

    unsafe fn create(w: i32, h: i32) -> Result<Self> {
        unsafe {
            let screen_dc = GetDC(HWND::default());
            if screen_dc.is_invalid() {
                return Err(anyhow!("GetDC(NULL) failed"));
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            ReleaseDC(HWND::default(), screen_dc);
            if mem_dc.is_invalid() {
                return Err(anyhow!("CreateCompatibleDC failed"));
            }

            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    // Negative height = top-down BGRA DIB already in display scanline order!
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

            let mut bits_ptr: *mut c_void = ptr::null_mut();
            let bmp = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0)
                .map_err(|e| {
                    let _ = DeleteDC(mem_dc);
                    anyhow!("CreateDIBSection({w}x{h}) failed: {e}")
                })?;
            if bmp.is_invalid() || bits_ptr.is_null() {
                let _ = DeleteObject(bmp);
                let _ = DeleteDC(mem_dc);
                return Err(anyhow!("CreateDIBSection({w}x{h}) returned null bits"));
            }
            let old_obj = SelectObject(mem_dc, bmp);
            Ok(Self {
                mem_dc,
                bmp,
                old_obj,
                bits: bits_ptr as *mut u8,
                w,
                h,
            })
        }
    }

    fn copy_out_bgra(&self) -> Vec<u8> {
        let len = (self.w as usize) * (self.h as usize) * 4;
        let mut out = Vec::with_capacity(len);
        unsafe {
            ptr::copy_nonoverlapping(self.bits, out.as_mut_ptr(), len);
            out.set_len(len);
        }
        out
    }

    fn copy_out_subrect_bgra(&self, sub: Rect) -> Vec<u8> {
        let x0 = sub.x.clamp(0, self.w) as usize;
        let y0 = sub.y.clamp(0, self.h) as usize;
        let x1 = (sub.x + sub.width).clamp(x0 as i32, self.w) as usize;
        let y1 = (sub.y + sub.height).clamp(y0 as i32, self.h) as usize;
        let sw = x1 - x0;
        let sh = y1 - y0;
        let src_stride = (self.w as usize) * 4;
        let dst_stride = sw * 4;
        let mut out: Vec<u8> = Vec::with_capacity(sh * dst_stride);
        unsafe {
            let dst_base: *mut u8 = out.as_mut_ptr();
            for row in 0..sh {
                let src = self.bits.add((y0 + row) * src_stride + x0 * 4);
                let dst = dst_base.add(row * dst_stride);
                ptr::copy_nonoverlapping(src, dst, dst_stride);
            }
            out.set_len(sh * dst_stride);
        }
        out
    }

    /// Computes a fast 64-bit FNV-1a hash directly in-place over `roi` (window-local coordinates)
    /// inside `self.bits`, performing zero heap allocations and ignoring alpha bytes.
    fn hash_roi_in_place(&self, roi: Option<Rect>) -> u64 {
        let (x0, y0, x1, y1) = match roi {
            Some(r) if !r.is_empty() => {
                let lx0 = r.x.clamp(0, self.w) as usize;
                let ly0 = r.y.clamp(0, self.h) as usize;
                let lx1 = (r.x + r.width).clamp(lx0 as i32, self.w) as usize;
                let ly1 = (r.y + r.height).clamp(ly0 as i32, self.h) as usize;
                if lx1 > lx0 && ly1 > ly0 {
                    (lx0, ly0, lx1, ly1)
                } else {
                    (0, 0, self.w as usize, self.h as usize)
                }
            }
            _ => (0, 0, self.w as usize, self.h as usize),
        };
        const RGB_MASK: u64 = 0x00FF_FFFF_00FF_FFFF;
        let mut hash: u64 = 0xcbf29ce484222325;
        let stride = (self.w as usize) * 4;
        let row_bytes = (x1 - x0) * 4;
        let pairs = row_bytes / 8;
        let step_y = if (x1 - x0) * (y1 - y0) > 1_000_000 { 2 } else { 1 };
        unsafe {
            for y in (y0..y1).step_by(step_y) {
                let row_ptr = self.bits.add(y * stride + x0 * 4);
                for p in 0..pairs {
                    let word = ptr::read_unaligned(row_ptr.add(p * 8) as *const u64) & RGB_MASK;
                    hash ^= word;
                    hash = hash.wrapping_mul(0x100000001b3);
                }
            }
        }
        hash
    }
}

impl Drop for ReusableDib {
    fn drop(&mut self) {
        unsafe {
            if !self.mem_dc.is_invalid() {
                if !self.old_obj.is_invalid() {
                    SelectObject(self.mem_dc, self.old_obj);
                }
                if !self.bmp.is_invalid() {
                    let _ = DeleteObject(self.bmp);
                }
                let _ = DeleteDC(self.mem_dc);
            }
        }
    }
}

fn dib_cache() -> &'static Mutex<Option<ReusableDib>> {
    static CACHE: OnceLock<Mutex<Option<ReusableDib>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Captures any virtual-desktop screen rectangle into a tight top-down BGRA buffer via GDI BitBlt.
pub fn capture_rect_gdi(rect: Rect) -> Result<Vec<u8>> {
    init_dpi_awareness();
    if rect.is_empty() {
        return Err(anyhow!("Cannot capture empty rectangle"));
    }

    let w = rect.width;
    let h = rect.height;
    let mut guard = dib_cache().lock();
    let dib = ReusableDib::ensure_size(&mut guard, w, h)?;

    unsafe {
        let screen_dc = GetDC(HWND::default());
        if screen_dc.is_invalid() {
            return Err(anyhow!("GetDC(NULL) failed"));
        }
        let blt_ok = BitBlt(
            dib.mem_dc,
            0,
            0,
            w,
            h,
            screen_dc,
            rect.x,
            rect.y,
            SRCCOPY | CAPTUREBLT,
        );
        ReleaseDC(HWND::default(), screen_dc);
        if blt_ok.is_err() {
            return Err(anyhow!("BitBlt failed for rect {:?}", rect));
        }
    }
    Ok(dib.copy_out_bgra())
}

/// Captures a specific application window directly via `PrintWindow(PW_RENDERFULLCONTENT)` into a
/// persistent zero-`GetDIBits` `CreateDIBSection`, allowing fast background capture even when occluded.
pub fn capture_window_print(hwnd_raw: u64, window_rect: Rect) -> Result<Vec<u8>> {
    init_dpi_awareness();
    if window_rect.is_empty() {
        return Err(anyhow!("Cannot PrintWindow an empty rect"));
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let w = window_rect.width;
    let h = window_rect.height;
    let mut guard = dib_cache().lock();
    let dib = ReusableDib::ensure_size(&mut guard, w, h)?;

    unsafe {
        let ok = PrintWindow(
            hwnd,
            dib.mem_dc,
            PRINT_WINDOW_FLAGS(PW_RENDERFULLCONTENT_FLAG),
        )
        .as_bool()
            || PrintWindow(hwnd, dib.mem_dc, PRINT_WINDOW_FLAGS(0)).as_bool();

        if !ok {
            return Err(anyhow!("PrintWindow failed for hwnd 0x{:X}", hwnd_raw));
        }
    }
    Ok(dib.copy_out_bgra())
}

/// Runs `PrintWindow` into the persistent `ReusableDib` and returns a zero-allocation in-place
/// FNV-1a hash restricted strictly to `roi_rel` (window-local coordinates), leaving the rendered
/// pixels hot in `ReusableDib` so the settled frame can be read out later without re-invoking
/// `PrintWindow`.
pub fn print_window_hash_roi(
    hwnd_raw: u64,
    window_rect: Rect,
    roi_rel: Option<Rect>,
) -> Result<u64> {
    init_dpi_awareness();
    if window_rect.is_empty() {
        return Err(anyhow!("Cannot PrintWindow an empty rect"));
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    let w = window_rect.width;
    let h = window_rect.height;
    let mut guard = dib_cache().lock();
    let dib = ReusableDib::ensure_size(&mut guard, w, h)?;

    unsafe {
        let ok = PrintWindow(
            hwnd,
            dib.mem_dc,
            PRINT_WINDOW_FLAGS(PW_RENDERFULLCONTENT_FLAG),
        )
        .as_bool()
            || PrintWindow(hwnd, dib.mem_dc, PRINT_WINDOW_FLAGS(0)).as_bool();

        if !ok {
            return Err(anyhow!("PrintWindow failed for hwnd 0x{:X}", hwnd_raw));
        }
    }
    Ok(dib.hash_roi_in_place(roi_rel))
}

/// Copies out pixels from the most recent `PrintWindow` still sitting in `ReusableDib` without
/// invoking `PrintWindow` again. If `sub_rel` is provided, copies only that window-local sub-rect.
pub fn copy_cached_dib_pixels(
    expected_w: i32,
    expected_h: i32,
    sub_rel: Option<Rect>,
) -> Option<(Rect, Vec<u8>)> {
    let guard = dib_cache().lock();
    let dib = guard.as_ref()?;
    if dib.w != expected_w || dib.h != expected_h || dib.bits.is_null() {
        return None;
    }
    if let Some(sub) = sub_rel {
        let x0 = sub.x.clamp(0, dib.w);
        let y0 = sub.y.clamp(0, dib.h);
        let x1 = (sub.x + sub.width).clamp(x0, dib.w);
        let y1 = (sub.y + sub.height).clamp(y0, dib.h);
        if x1 > x0 && y1 > y0 {
            let clamped = Rect::new(x0, y0, x1 - x0, y1 - y0);
            return Some((clamped, dib.copy_out_subrect_bgra(clamped)));
        }
    }
    Some((Rect::new(0, 0, dib.w, dib.h), dib.copy_out_bgra()))
}
