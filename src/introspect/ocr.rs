use crate::capture::encode::RawFrame;
use crate::types::{OcrLine, OcrResult, OcrWord, Rect, elapsed_us};
use anyhow::{Result, anyhow};
use std::collections::HashSet;
use std::ptr;
use std::sync::OnceLock;
use std::time::Instant;
use windows::Graphics::Imaging::{
    BitmapAlphaMode, BitmapBufferAccessMode, BitmapPixelFormat, SoftwareBitmap,
};
use windows::Media::Ocr::OcrEngine;
use windows::Win32::System::WinRT::{IMemoryBufferByteAccess, RO_INIT_MULTITHREADED, RoInitialize};
use windows::core::Interface;

/// Agile MTA-cached WinRT `OcrEngine` so repeat OCR calls skip language-profile and model creation.
struct CachedOcrEngine(OcrEngine);
unsafe impl Send for CachedOcrEngine {}
unsafe impl Sync for CachedOcrEngine {}

fn shared_ocr_engine() -> Result<&'static OcrEngine> {
    static ENGINE: OnceLock<Result<CachedOcrEngine, String>> = OnceLock::new();
    let res = ENGINE.get_or_init(|| {
        unsafe {
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
        }
        OcrEngine::TryCreateFromUserProfileLanguages()
            .map(CachedOcrEngine)
            .map_err(|e| {
                format!("Windows OcrEngine unavailable (install a Windows OCR language pack): {e}")
            })
    });
    match res {
        Ok(c) => Ok(&c.0),
        Err(msg) => Err(anyhow!("{msg}")),
    }
}

/// Per-row perceptual signature (exact 64-bit hash + 64-bucket horizontal ink mask + 64-bucket luma).
/// Tolerates +-1..6 RGB DirectWrite/ClearType fractional-DPI subpixel shifts during vertical scroll
/// while rejecting genuine character/line changes.
#[derive(Debug, Clone)]
pub struct RowSignature {
    pub exact_hash: u64,
    pub ink_mask: u64,
    pub luma64: [u8; 64],
}

/// Per-HWND cached scanline fingerprint and OCR result for pixel-exact differential strip OCR.
#[derive(Debug, Clone)]
pub struct OcrFrameCache {
    pub rect: Rect,
    pub width: u32,
    pub height: u32,
    pub row_hashes: Vec<u64>,
    pub row_sigs: Vec<RowSignature>,
    pub result: OcrResult,
}

fn detect_consensus_bg(frame: &RawFrame) -> (i16, i16, i16) {
    let w = frame.width as usize;
    let h = frame.height as usize;
    if w < 20 || h < 20 {
        return (0, 0, 0);
    }
    let ix = 8.min(w / 4);
    let iy = 8.min(h / 4);
    let pts = [
        (ix, iy),
        (w - 1 - ix, iy),
        (ix, h - 1 - iy),
        (w - 1 - ix, h - 1 - iy),
        (w / 2, iy),
        (w / 2, h - 1 - iy),
    ];
    let samples: [(i16, i16, i16); 6] = pts.map(|(x, y)| {
        let i = (y * w + x) * 4;
        (frame.bgra[i] as i16, frame.bgra[i + 1] as i16, frame.bgra[i + 2] as i16)
    });
    for &cand in &samples {
        let agrees = samples
            .iter()
            .filter(|&&(b, g, r)| (b - cand.0).abs() <= 5 && (g - cand.1).abs() <= 5 && (r - cand.2).abs() <= 5)
            .count();
        if agrees >= 3 {
            return cand;
        }
    }
    samples[0]
}

/// Computes both exact FNV-1a row hashes and ClearType/fractional-DPI-tolerant 64-bucket row
/// signatures in one ~90us linear scan.
pub fn compute_row_signatures(frame: &RawFrame) -> (Vec<u64>, Vec<RowSignature>) {
    let w = frame.width as usize;
    let h = frame.height as usize;
    let stride = w * 4;
    let mut hashes = Vec::with_capacity(h);
    let mut sigs = Vec::with_capacity(h);
    let (bg_b, bg_g, bg_r) = detect_consensus_bg(frame);
    const RGB_MASK: u64 = 0x00FF_FFFF_00FF_FFFF;

    for y in 0..h {
        let row = &frame.bgra[y * stride..(y + 1) * stride];
        let mut hash: u64 = 0xcbf29ce484222325;
        for chunk in row.chunks_exact(8) {
            let word = u64::from_ne_bytes(chunk.try_into().unwrap()) & RGB_MASK;
            hash ^= word;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        if (w & 1) == 1 && stride >= 4 {
            let tail = &row[stride - 4..];
            let word = (tail[0] as u64) | ((tail[1] as u64) << 8) | ((tail[2] as u64) << 16);
            hash ^= word;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hashes.push(hash);

        let mut ink_mask = 0u64;
        let mut luma64 = [0u8; 64];
        // Exclude narrow right-edge scrollbar gutter (~18-24px on wide frames) from scroll
        // signatures so a moving scrollbar thumb never defeats vertical scroll detection,
        // while keeping full width in `exact_hash` for pixel-exact cache hits.
        let sig_w = if w >= 300 {
            w.saturating_sub(24.min(w / 16))
        } else {
            w
        };
        if sig_w > 0 {
            for b in 0..64usize {
                let x0 = (b * sig_w) / 64;
                let x1 = (((b + 1) * sig_w) / 64).max(x0 + 1).min(sig_w);
                let step = ((x1 - x0) / 4).max(1);
                let mut sum_luma = 0u32;
                let mut cnt = 0u32;
                let mut has_ink = false;
                let mut x = x0;
                while x < x1 {
                    let i = x * 4;
                    let pb = row[i] as i16;
                    let pg = row[i + 1] as i16;
                    let pr = row[i + 2] as i16;
                    if (pb - bg_b).abs() > 24 || (pg - bg_g).abs() > 24 || (pr - bg_r).abs() > 24 {
                        has_ink = true;
                    }
                    sum_luma += ((pr as u32) + ((pg as u32) << 1) + (pb as u32)) >> 2;
                    cnt += 1;
                    x += step;
                }
                if has_ink {
                    ink_mask |= 1u64 << b;
                }
                luma64[b] = (sum_luma / cnt.max(1)) as u8;
            }
        }
        sigs.push(RowSignature {
            exact_hash: hash,
            ink_mask,
            luma64,
        });
    }
    (hashes, sigs)
}

pub fn compute_row_hashes(frame: &RawFrame) -> Vec<u64> {
    compute_row_signatures(frame).0
}

fn rows_perceptually_match(a: &RowSignature, b: &RowSignature) -> bool {
    if a.exact_hash == b.exact_hash {
        return true;
    }
    if (a.ink_mask ^ b.ink_mask).count_ones() > 2 {
        return false;
    }
    let mut sum_diff = 0u32;
    let mut max_diff = 0u32;
    for i in 0..64 {
        let d = (a.luma64[i] as i16 - b.luma64[i] as i16).unsigned_abs() as u32;
        sum_diff += d;
        if d > max_diff {
            max_diff = d;
        }
    }
    sum_diff <= 220 && max_diff <= 22
}

/// Checks if `cur_sig` matches `prev_sigs` at index `py` allowing +-1px fractional-DPI rounding.
fn row_matches_near(cur_sig: &RowSignature, prev_sigs: &[RowSignature], py: usize) -> bool {
    if rows_perceptually_match(cur_sig, &prev_sigs[py]) {
        return true;
    }
    if py > 0 && rows_perceptually_match(cur_sig, &prev_sigs[py - 1]) {
        return true;
    }
    if py + 1 < prev_sigs.len() && rows_perceptually_match(cur_sig, &prev_sigs[py + 1]) {
        return true;
    }
    false
}

/// Detects uniform background margins on `frame` and returns the tight ink bounding box (in
/// frame-local coordinates with generous 12px quiet-zone padding for WinRT OCR accuracy).
/// Returns `Ok(None)` if the frame is solid uniform background (zero text to recognize), or
/// `Ok(Some(sub_rel))` if trimming saves at least 15% of pixel area.
fn detect_trimmed_ink_subrect(frame: &RawFrame) -> Option<Option<Rect>> {
    let w = frame.width as usize;
    let h = frame.height as usize;
    if w < 32 || h < 20 {
        return None;
    }
    let ix = 8.min(w / 4);
    let iy = 8.min(h / 4);
    let sample_pts = [
        (ix, iy),
        (w - 1 - ix, iy),
        (ix, h - 1 - iy),
        (w - 1 - ix, h - 1 - iy),
        (w / 2, iy),
        (w / 2, h - 1 - iy),
    ];
    let read_rgb = |x: usize, y: usize| -> (i16, i16, i16) {
        let i = (y * w + x) * 4;
        (frame.bgra[i] as i16, frame.bgra[i + 1] as i16, frame.bgra[i + 2] as i16)
    };
    let samples: [(i16, i16, i16); 6] = sample_pts.map(|(x, y)| read_rgb(x, y));

    // Find a consensus background color shared by at least 4 of the 6 inset border sample points.
    let mut bg: Option<(i16, i16, i16)> = None;
    for &cand in &samples {
        let agrees = samples
            .iter()
            .filter(|&&(b, g, r)| (b - cand.0).abs() <= 5 && (g - cand.1).abs() <= 5 && (r - cand.2).abs() <= 5)
            .count();
        if agrees >= 4 {
            bg = Some(cand);
            break;
        }
    }
    let (bg_b, bg_g, bg_r) = bg?;

    let mut min_x = w;
    let mut min_y = h;
    let mut max_x = 0usize;
    let mut max_y = 0usize;
    let mut found = false;
    let stride = w * 4;

    // Inset scan by 2px so 1px window/pane divider lines along crop edges do not defeat trimming.
    let scan_x0 = 2.min(w / 4);
    let scan_x1 = w.saturating_sub(2).max(scan_x0 + 1);
    let scan_y0 = 2.min(h / 4);
    let scan_y1 = h.saturating_sub(2).max(scan_y0 + 1);

    for y in (scan_y0..scan_y1).step_by(2) {
        let row = &frame.bgra[y * stride..(y + 1) * stride];
        for x in (scan_x0..scan_x1).step_by(2) {
            let i = x * 4;
            if (row[i] as i16 - bg_b).abs() > 12
                || (row[i + 1] as i16 - bg_g).abs() > 12
                || (row[i + 2] as i16 - bg_r).abs() > 12
            {
                found = true;
                if x < min_x {
                    min_x = x;
                }
                if x > max_x {
                    max_x = x;
                }
                if y < min_y {
                    min_y = y;
                }
                if y > max_y {
                    max_y = y;
                }
            }
        }
    }

    if !found {
        return Some(None);
    }

    let pad = 12usize;
    let x0 = min_x.saturating_sub(pad);
    let y0 = min_y.saturating_sub(pad);
    let x1 = (max_x + 2 + pad).min(w);
    let y1 = (max_y + 2 + pad).min(h);
    let tw = x1.saturating_sub(x0);
    let th = y1.saturating_sub(y0);
    if tw >= 16 && th >= 12 && (tw * th) * 100 < (w * h) * 85 {
        Some(Some(Rect::new(x0 as i32, y0 as i32, tw as i32, th as i32)))
    } else {
        None
    }
}

fn recognize_frame_trimmed(frame: &RawFrame) -> Result<OcrResult> {
    let start = Instant::now();
    match detect_trimmed_ink_subrect(frame) {
        Some(None) => Ok(OcrResult {
            region: frame.rect,
            text: String::new(),
            lines: Vec::new(),
            elapsed_us: elapsed_us(start),
            fast_path: Some("empty".into()),
        }),
        Some(Some(sub_rel)) => {
            let abs = Rect::new(
                frame.rect.x + sub_rel.x,
                frame.rect.y + sub_rel.y,
                sub_rel.width,
                sub_rel.height,
            );
            if let Some(sub) = frame.crop(abs) {
                let mut res = recognize_frame(&sub)?;
                res.region = frame.rect;
                res.elapsed_us = elapsed_us(start);
                res.fast_path = Some(format!("trimmed({}x{})", sub.width, sub.height));
                return Ok(res);
            }
            recognize_frame(frame)
        }
        None => {
            let mut res = recognize_frame(frame)?;
            res.fast_path = Some(format!("full({}x{})", frame.width, frame.height));
            Ok(res)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerticalScroll {
    Up {
        dy: usize,
        static_top: usize,
        overlap_end: usize,
        first_mismatch_in_overlap: Option<usize>,
    },
    Down {
        dy: usize,
        static_bot: usize,
        overlap_start: usize,
        last_mismatch_in_overlap: Option<usize>,
    },
}

/// Detects vertical scroll shift between `prev_sigs` and `cur_sigs` in ~50us, tolerating
/// DirectWrite/ClearType fractional-DPI subpixel shifts (+-1px rounding), static top/bottom
/// headers/footers (tab strips, toolbars, borders, status bars), and right-edge scrollbars.
fn detect_vertical_scroll(
    prev: &[RowSignature],
    cur: &[RowSignature],
) -> Option<VerticalScroll> {
    let h = cur.len();
    if prev.len() != h || h < 64 {
        return None;
    }

    // Detect any unchanged static top header band (e.g. window chrome, tab bar, column header)
    // and static bottom footer band (status bar, input border) up to 30% of height so static
    // chrome included in loose crops never causes a false mismatch at y=0 or y=h-1.
    let max_static = (h * 3) / 10;
    let mut static_top = 0usize;
    while static_top < max_static && rows_perceptually_match(&cur[static_top], &prev[static_top]) {
        static_top += 1;
    }
    let mut static_bot = h;
    while static_bot > h.saturating_sub(max_static)
        && static_bot > static_top + 64
        && rows_perceptually_match(&cur[static_bot - 1], &prev[static_bot - 1])
    {
        static_bot -= 1;
    }

    let body_h = static_bot.saturating_sub(static_top);
    if body_h < 64 {
        return None;
    }

    const ANCHOR_H: usize = 18;
    // Collect up to 3 well-spaced distinctive text-bearing anchor bands inside [static_top..static_bot]
    // so both large scroll-ups (overlap at top) and large scroll-downs (overlap at bottom)
    // always hit an overlapping anchor outside static headers/footers.
    let mut anchors: Vec<usize> = Vec::with_capacity(3);
    let zones = [
        (static_top + body_h / 12, static_top + body_h / 3),
        (static_top + body_h / 3, static_top + (body_h * 2) / 3),
        (
            static_top + (body_h * 2) / 3,
            static_bot.saturating_sub(ANCHOR_H),
        ),
    ];
    for (z_start, z_end) in zones {
        let mut y = z_start;
        let limit = z_end.min(static_bot.saturating_sub(ANCHOR_H));
        while y <= limit {
            let mut distinct_rows = HashSet::with_capacity(ANCHOR_H);
            let mut inked = 0usize;
            for row in y..y + ANCHOR_H {
                let m = cur[row].ink_mask;
                if m.count_ones() >= 2 {
                    inked += 1;
                    distinct_rows.insert(cur[row].exact_hash);
                }
            }
            if inked >= 4 && distinct_rows.len() >= 3 {
                anchors.push(y);
                break;
            }
            y += 6;
        }
    }
    if anchors.is_empty() {
        return None;
    }

    // Compute active vertical ink bounds of `prev` inside [static_top..static_bot] so unused empty
    // margins at the bottom (common in terminals/chats) are not miscounted against newly scrolled-in text!
    let prev_active_top = (static_top..static_bot)
        .find(|&y| prev[y].ink_mask != 0)
        .unwrap_or(static_top)
        .saturating_sub(4)
        .max(static_top);
    let prev_active_bot = (static_top..static_bot)
        .rev()
        .find(|&y| prev[y].ink_mask != 0)
        .map(|y| (y + 5).min(static_bot))
        .unwrap_or(static_bot);

    for a_y in anchors {
        // Scan `prev` inside [static_top..=static_bot - ANCHOR_H] for a matching anchor at p_y != a_y.
        for p_y in static_top..=(static_bot - ANCHOR_H) {
            if p_y == a_y {
                continue;
            }
            let mut anchor_hits = 0usize;
            let mut anchor_ok = true;
            for k in 0..ANCHOR_H {
                if row_matches_near(&cur[a_y + k], prev, p_y + k) {
                    anchor_hits += 1;
                } else if k + 1 - anchor_hits > 2 {
                    anchor_ok = false;
                    break;
                }
            }
            if !anchor_ok || anchor_hits < ANCHOR_H - 2 {
                continue;
            }

            if p_y > a_y {
                // Content scrolled UP by dy pixels (new lines appeared at bottom).
                let raw_dy = p_y - a_y;
                if raw_dy < 8 || static_top + raw_dy + 40 > prev_active_bot {
                    continue;
                }
                let mut dy = raw_dy;
                let mut best_exact = 0usize;
                let max_cand = prev_active_bot.saturating_sub(static_top + 40);
                for cand in raw_dy.saturating_sub(1)..=(raw_dy + 1).min(max_cand) {
                    let ov_end = prev_active_bot - cand;
                    let exact = (static_top..ov_end)
                        .filter(|&r| rows_perceptually_match(&cur[r], &prev[r + cand]))
                        .count();
                    if exact > best_exact {
                        best_exact = exact;
                        dy = cand;
                    }
                }
                let ov_end = prev_active_bot - dy;
                let ov_len = ov_end.saturating_sub(static_top);
                if ov_len < 40 {
                    continue;
                }
                let mut matched = 0usize;
                let mut consec_miss = 0usize;
                let mut first_mismatch: Option<usize> = None;
                for r in static_top..ov_end {
                    if row_matches_near(&cur[r], prev, r + dy) {
                        matched += 1;
                        consec_miss = 0;
                    } else if r + 6 < ov_end {
                        consec_miss += 1;
                        if consec_miss >= 3 && first_mismatch.is_none() {
                            first_mismatch = Some(r.saturating_sub(2));
                        }
                    }
                }
                if matched * 100 >= ov_len * 90 {
                    return Some(VerticalScroll::Up {
                        dy,
                        static_top,
                        overlap_end: ov_end,
                        first_mismatch_in_overlap: first_mismatch,
                    });
                }
            } else {
                // Content scrolled DOWN by dy pixels (new lines appeared at top).
                let raw_dy = a_y - p_y;
                if raw_dy < 8 || prev_active_top + raw_dy + 40 > static_bot {
                    continue;
                }
                let mut dy = raw_dy;
                let mut best_exact = 0usize;
                let max_cand = static_bot.saturating_sub(prev_active_top + 40);
                for cand in raw_dy.saturating_sub(1)..=(raw_dy + 1).min(max_cand) {
                    let ov_start = prev_active_top + cand;
                    let exact = (ov_start..static_bot)
                        .filter(|&r| rows_perceptually_match(&cur[r], &prev[r - cand]))
                        .count();
                    if exact > best_exact {
                        best_exact = exact;
                        dy = cand;
                    }
                }
                let ov_start = prev_active_top + dy;
                let ov_len = static_bot.saturating_sub(ov_start);
                if ov_len < 40 {
                    continue;
                }
                let mut matched = 0usize;
                let mut consec_miss = 0usize;
                let mut last_mismatch: Option<usize> = None;
                for r in ov_start..static_bot {
                    if row_matches_near(&cur[r], prev, r - dy) {
                        matched += 1;
                        consec_miss = 0;
                    } else if r > ov_start + 6 {
                        consec_miss += 1;
                        if consec_miss >= 3 {
                            last_mismatch = Some(r);
                        }
                    }
                }
                if matched * 100 >= ov_len * 90 {
                    return Some(VerticalScroll::Down {
                        dy,
                        static_bot,
                        overlap_start: ov_start,
                        last_mismatch_in_overlap: last_mismatch,
                    });
                }
            }
        }
    }
    None
}

fn shift_ocr_line(mut line: OcrLine, delta_y: i32) -> OcrLine {
    line.rect.y += delta_y;
    for w in &mut line.words {
        w.rect.y += delta_y;
    }
    line
}

fn merge_ocr_lines(mut kept: Vec<OcrLine>, fresh: Vec<OcrLine>) -> Vec<OcrLine> {
    for fl in fresh {
        let fcy = fl.rect.y + fl.rect.height / 2;
        let dup = kept.iter().any(|kl| {
            let kcy = kl.rect.y + kl.rect.height / 2;
            (fcy - kcy).abs() <= 4
        });
        if !dup {
            kept.push(fl);
        }
    }
    kept.sort_by_key(|l| (l.rect.y + l.rect.height / 2, l.rect.x));
    kept
}

/// Pixel-exact differential scroll-aware OCR:
/// - Identical frames return cached results in ~0.05ms (zero WinRT calls, zero glyph jitter).
/// - Vertically scrolled terminals/logs/chats reuse all shifted cached lines and OCR only the
///   newly exposed strip (3-6x faster with zero jitter on scrolled lines).
/// - Localized in-place updates OCR only the dirty horizontal band.
/// - Full redraws still auto-trim empty background margins before invoking WinRT OCR.
pub fn recognize_frame_incremental(
    frame: &RawFrame,
    prev_cache: Option<&OcrFrameCache>,
) -> Result<(OcrResult, OcrFrameCache)> {
    let start = Instant::now();
    if frame.width == 0 || frame.height == 0 {
        return Err(anyhow!("Cannot run OCR on empty frame"));
    }
    let (cur_hashes, cur_sigs) = compute_row_signatures(frame);
    let h = frame.height as usize;

    if let Some(prev) = prev_cache {
        if prev.rect == frame.rect && prev.width == frame.width && prev.height == frame.height {
            // Fast Path 0: Pixel-identical frame (~0.05ms, zero glyph jitter).
            if prev.row_hashes == cur_hashes {
                let mut res = prev.result.clone();
                res.elapsed_us = elapsed_us(start);
                res.fast_path = Some("cache_hit".into());
                let cache = OcrFrameCache {
                    rect: frame.rect,
                    width: frame.width,
                    height: frame.height,
                    row_hashes: cur_hashes,
                    row_sigs: cur_sigs,
                    result: res.clone(),
                };
                return Ok((res, cache));
            }

            // Fast Path 1: Vertical scroll shift (DirectWrite/fractional-DPI & static-chrome tolerant).
            if let Some(scroll) = detect_vertical_scroll(&prev.row_sigs, &cur_sigs) {
                match scroll {
                    VerticalScroll::Up {
                        dy,
                        static_top,
                        overlap_end,
                        first_mismatch_in_overlap,
                    } => {
                        let clean_limit = match first_mismatch_in_overlap {
                            Some(m) => m.saturating_sub(14).min(overlap_end),
                            None => overlap_end,
                        } as i32;

                        if clean_limit - (static_top as i32) >= 24 {
                            let mut kept = Vec::new();
                            let st_i32 = static_top as i32;
                            for l in &prev.result.lines {
                                let orig_top = l.rect.y - frame.rect.y;
                                let orig_bot = orig_top + l.rect.height;
                                // Preserve any static header lines above `static_top` unshifted.
                                if st_i32 > 0 && orig_bot <= st_i32 - 2 {
                                    kept.push(l.clone());
                                    continue;
                                }
                                let local_top = orig_top - dy as i32;
                                let local_bot = local_top + l.rect.height;
                                if local_top >= st_i32 && local_bot <= clean_limit - 2 {
                                    kept.push(shift_ocr_line(l.clone(), -(dy as i32)));
                                }
                            }
                            let strip_y0 = kept
                                .iter()
                                .map(|l| l.rect.bottom() - frame.rect.y)
                                .max()
                                .unwrap_or(st_i32)
                                .min(clean_limit)
                                .max(st_i32) as usize;
                            let strip_h = h.saturating_sub(strip_y0);
                            if strip_h > 0 && strip_h * 100 < h * 85 {
                                let strip_abs = Rect::new(
                                    frame.rect.x,
                                    frame.rect.y + strip_y0 as i32,
                                    frame.width as i32,
                                    strip_h as i32,
                                );
                                if let Some(strip_frame) = frame.crop(strip_abs) {
                                    let strip_res = recognize_frame_trimmed(&strip_frame)?;
                                    let inner = strip_res.fast_path.clone().unwrap_or_default();
                                    let lines = merge_ocr_lines(kept, strip_res.lines);
                                    let text = lines
                                        .iter()
                                        .map(|l| l.text.as_str())
                                        .collect::<Vec<_>>()
                                        .join("\n");
                                    let res = OcrResult {
                                        region: frame.rect,
                                        text,
                                        lines,
                                        elapsed_us: elapsed_us(start),
                                        fast_path: Some(format!(
                                            "scroll_up(dy={},st={},strip={}x{},inner={})",
                                            dy, static_top, strip_frame.width, strip_frame.height, inner
                                        )),
                                    };
                                    let cache = OcrFrameCache {
                                        rect: frame.rect,
                                        width: frame.width,
                                        height: frame.height,
                                        row_hashes: cur_hashes,
                                        row_sigs: cur_sigs,
                                        result: res.clone(),
                                    };
                                    return Ok((res, cache));
                                }
                            }
                        }
                    }
                    VerticalScroll::Down {
                        dy,
                        static_bot,
                        overlap_start,
                        last_mismatch_in_overlap,
                    } => {
                        let clean_start = match last_mismatch_in_overlap {
                            Some(m) => (m + 14).max(overlap_start).min(static_bot),
                            None => overlap_start,
                        } as i32;

                        let sb_i32 = static_bot as i32;
                        if (sb_i32 - clean_start) >= 24 {
                            let mut kept = Vec::new();
                            for l in &prev.result.lines {
                                let orig_top = l.rect.y - frame.rect.y;
                                if sb_i32 < h as i32 && orig_top >= sb_i32 + 2 {
                                    kept.push(l.clone());
                                    continue;
                                }
                                let local_top = orig_top + dy as i32;
                                let local_bot = local_top + l.rect.height;
                                if local_top >= clean_start + 2 && local_bot <= sb_i32 {
                                    kept.push(shift_ocr_line(l.clone(), dy as i32));
                                }
                            }
                            let strip_y1 = kept
                                .iter()
                                .filter(|l| l.rect.y - frame.rect.y < sb_i32)
                                .map(|l| l.rect.y - frame.rect.y)
                                .min()
                                .unwrap_or(sb_i32)
                                .max(clean_start)
                                .min(sb_i32) as usize;
                            if strip_y1 > 0 && strip_y1 * 100 < h * 85 {
                                let strip_abs = Rect::new(
                                    frame.rect.x,
                                    frame.rect.y,
                                    frame.width as i32,
                                    strip_y1 as i32,
                                );
                                if let Some(strip_frame) = frame.crop(strip_abs) {
                                    let strip_res = recognize_frame_trimmed(&strip_frame)?;
                                    let inner = strip_res.fast_path.clone().unwrap_or_default();
                                    let lines = merge_ocr_lines(kept, strip_res.lines);
                                    let text = lines
                                        .iter()
                                        .map(|l| l.text.as_str())
                                        .collect::<Vec<_>>()
                                        .join("\n");
                                    let res = OcrResult {
                                        region: frame.rect,
                                        text,
                                        lines,
                                        elapsed_us: elapsed_us(start),
                                        fast_path: Some(format!(
                                            "scroll_down(dy={},sb={},strip={}x{},inner={})",
                                            dy, static_bot, strip_frame.width, strip_frame.height, inner
                                        )),
                                    };
                                    let cache = OcrFrameCache {
                                        rect: frame.rect,
                                        width: frame.width,
                                        height: frame.height,
                                        row_hashes: cur_hashes,
                                        row_sigs: cur_sigs,
                                        result: res.clone(),
                                    };
                                    return Ok((res, cache));
                                }
                            }
                        }
                    }
                }
            }

            // Fast Path 2: Localized in-place dirty horizontal band (dialogs, prompts, HUD bars).
            let mut dirty_min = h;
            let mut dirty_max = 0usize;
            for y in 0..h {
                if cur_hashes[y] != prev.row_hashes[y] {
                    if y < dirty_min {
                        dirty_min = y;
                    }
                    if y > dirty_max {
                        dirty_max = y;
                    }
                }
            }
            if dirty_min <= dirty_max {
                let band_y0 = dirty_min.saturating_sub(14) as i32;
                let band_y1 = (dirty_max + 15).min(h) as i32;
                if ((band_y1 - band_y0) as usize) * 100 < h * 65 {
                    let mut kept_above = Vec::new();
                    let mut kept_below = Vec::new();
                    for l in &prev.result.lines {
                        let local_top = l.rect.y - frame.rect.y;
                        let local_bot = local_top + l.rect.height;
                        if local_bot <= band_y0 - 2 {
                            kept_above.push(l.clone());
                        } else if local_top >= band_y1 + 2 {
                            kept_below.push(l.clone());
                        }
                    }
                    let strip_y0 = kept_above
                        .iter()
                        .map(|l| l.rect.bottom() - frame.rect.y)
                        .max()
                        .unwrap_or(0)
                        .min(band_y0)
                        .max(0) as usize;
                    let strip_y1 = kept_below
                        .iter()
                        .map(|l| l.rect.y - frame.rect.y)
                        .min()
                        .unwrap_or(h as i32)
                        .max(band_y1)
                        .min(h as i32) as usize;
                    let strip_h = strip_y1.saturating_sub(strip_y0);
                    if strip_h > 0 && strip_h * 100 < h * 75 {
                        let strip_abs = Rect::new(
                            frame.rect.x,
                            frame.rect.y + strip_y0 as i32,
                            frame.width as i32,
                            strip_h as i32,
                        );
                        if let Some(strip_frame) = frame.crop(strip_abs) {
                            let strip_res = recognize_frame_trimmed(&strip_frame)?;
                            let inner = strip_res.fast_path.clone().unwrap_or_default();
                            let mut kept = kept_above;
                            kept.extend(kept_below);
                            let lines = merge_ocr_lines(kept, strip_res.lines);
                            let text = lines
                                .iter()
                                .map(|l| l.text.as_str())
                                .collect::<Vec<_>>()
                                .join("\n");
                            let res = OcrResult {
                                region: frame.rect,
                                text,
                                lines,
                                elapsed_us: elapsed_us(start),
                                fast_path: Some(format!(
                                    "dirty_band({}x{},inner={})",
                                    strip_frame.width, strip_frame.height, inner
                                )),
                            };
                            let cache = OcrFrameCache {
                                rect: frame.rect,
                                width: frame.width,
                                height: frame.height,
                                row_hashes: cur_hashes,
                                row_sigs: cur_sigs,
                                result: res.clone(),
                            };
                            return Ok((res, cache));
                        }
                    }
                }
            }
        }
    }

    // Fast Path 3: Full frame (with blank-margin auto-trimming).
    let mut res = recognize_frame_trimmed(frame)?;
    res.elapsed_us = elapsed_us(start);
    let cache = OcrFrameCache {
        rect: frame.rect,
        width: frame.width,
        height: frame.height,
        row_hashes: cur_hashes,
        row_sigs: cur_sigs,
        result: res.clone(),
    };
    Ok((res, cache))
}

/// Strips ASCII control characters and Unicode bidi/zero-width spoofing codepoints from
/// untrusted screen-captured OCR text, and normalizes monospace slashed-zero OCR confusables
/// (`Ø`/`ø`) back to `'0'` strictly inside numeric or hexadecimal token contexts.
pub fn sanitize_ocr_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            let u = c as u32;
            if (u <= 0x1F && c != '\n' && c != '\t') || u == 0x7F {
                return false;
            }
            if matches!(
                u,
                0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
            ) {
                return false;
            }
            true
        })
        .collect();
    normalize_numeric_slashed_zero(&cleaned)
}

/// Converts slashed-zero OCR misreads (`Ø`/`ø`, common on Consolas/Cascadia/JetBrains Mono) to
/// `'0'` strictly when adjacent to numeric/hex characters, leaving genuine Nordic prose untouched.
fn normalize_numeric_slashed_zero(s: &str) -> String {
    if !s.contains('Ø') && !s.contains('ø') {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == 'Ø' || c == 'ø' {
            let prev = i.checked_sub(1).and_then(|k| chars.get(k)).copied();
            let next = chars.get(i + 1).copied();
            let is_num_ctx = |o: Option<char>| {
                matches!(
                    o,
                    Some('0'..='9' | '.' | '%' | ':' | '=' | '+' | '-' | 'Ø' | 'ø')
                )
            };
            let is_hex_prefix = matches!(next, Some('x' | 'X'))
                && matches!(
                    chars.get(i + 2),
                    Some('0'..='9' | 'a'..='f' | 'A'..='F' | 'Ø' | 'ø')
                );
            if is_num_ctx(prev) || is_num_ctx(next) || is_hex_prefix {
                out.push('0');
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// Runs native Windows 10/11 WinRT OCR (`Windows.Media.Ocr`) directly on a captured BGRA frame,
/// caching the WinRT engine across calls and stitching column-fragmented monospace/terminal lines
/// back into clean left-to-right, top-to-bottom reading order.
pub fn recognize_frame(frame: &RawFrame) -> Result<OcrResult> {
    let start = Instant::now();
    if frame.width == 0 || frame.height == 0 {
        return Err(anyhow!("Cannot run OCR on empty frame"));
    }

    unsafe {
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
    }

    let engine = shared_ocr_engine()?;

    let max_dim = OcrEngine::MaxImageDimension().unwrap_or(4096);
    if frame.width > max_dim || frame.height > max_dim {
        return Err(anyhow!(
            "Frame {}x{} exceeds Windows OCR max dimension {}px (crop to a window or region)",
            frame.width,
            frame.height,
            max_dim
        ));
    }

    let bitmap = SoftwareBitmap::CreateWithAlpha(
        BitmapPixelFormat::Bgra8,
        frame.width as i32,
        frame.height as i32,
        BitmapAlphaMode::Premultiplied,
    )?;

    // Single-pass copy into SoftwareBitmap buffer.
    // On dark-mode surfaces (consensus bg luma < 65, e.g. terminals/MUDs/dark IDEs),
    // apply an in-place color-distance contrast stretch and invert onto light paper (~0.15ms)
    // so WinRT OCR reads dim/colored monospace digits cleanly without extra allocations.
    let (bg_b, bg_g, bg_r) = detect_consensus_bg(frame);
    let bg_luma = (bg_r + (bg_g << 1) + bg_b) >> 2;
    let invert_dark_mode = bg_luma < 65;

    {
        let buf = bitmap.LockBuffer(BitmapBufferAccessMode::Write)?;
        let reference = buf.CreateReference()?;
        let byte_access: IMemoryBufferByteAccess = reference.cast()?;
        let plane = buf.GetPlaneDescription(0)?;
        let mut dst_ptr: *mut u8 = ptr::null_mut();
        let mut dst_cap: u32 = 0;
        unsafe {
            byte_access.GetBuffer(&mut dst_ptr, &mut dst_cap)?;
            let w = frame.width as usize;
            let src_stride = w * 4;
            let dst_stride = plane.Stride as usize;
            let h = frame.height as usize;
            if !invert_dark_mode {
                if dst_stride == src_stride && (dst_cap as usize) >= frame.bgra.len() {
                    ptr::copy_nonoverlapping(frame.bgra.as_ptr(), dst_ptr, frame.bgra.len());
                } else {
                    for row in 0..h {
                        let s = frame.bgra.as_ptr().add(row * src_stride);
                        let d = dst_ptr.add(plane.StartIndex as usize + row * dst_stride);
                        ptr::copy_nonoverlapping(s, d, src_stride);
                    }
                }
            } else {
                for row in 0..h {
                    let s_row = &frame.bgra[row * src_stride..(row + 1) * src_stride];
                    let d_row = dst_ptr.add(plane.StartIndex as usize + row * dst_stride);
                    for x in 0..w {
                        let off = x * 4;
                        let db = (s_row[off] as i16 - bg_b).abs() as i32;
                        let dg = (s_row[off + 1] as i16 - bg_g).abs() as i32;
                        let dr = (s_row[off + 2] as i16 - bg_r).abs() as i32;
                        let delta = db.max(dg).max(dr);
                        // Smooth zero-deadzone linear contrast ramp [0..210]: preserves ClearType
                        // subpixel anti-aliasing on thin horizontal crossbars and dim ANSI colors
                        // (preventing broken digits/brackets) while normalizing to dark-on-light.
                        const INK_HI: i32 = 210;
                        let ink = ((delta * 255) / INK_HI).min(255) as u8;
                        let v = 255u8 - ink;
                        *d_row.add(off) = v;
                        *d_row.add(off + 1) = v;
                        *d_row.add(off + 2) = v;
                        *d_row.add(off + 3) = 255;
                    }
                }
            }
        }
    }

    let win_res = engine.RecognizeAsync(&bitmap)?.get()?;
    let win_lines = win_res.Lines()?;
    let line_count = win_lines.Size()?;

    let mut raw_lines = Vec::with_capacity(line_count as usize);
    for li in 0..line_count {
        let wl = win_lines.GetAt(li)?;
        let line_text = sanitize_ocr_text(&wl.Text()?.to_string());
        let win_words = wl.Words()?;
        let word_count = win_words.Size()?;
        let mut words = Vec::with_capacity(word_count as usize);
        let mut line_rect = Rect::default();

        for wi in 0..word_count {
            let ww = win_words.GetAt(wi)?;
            let word_text = sanitize_ocr_text(&ww.Text()?.to_string());
            let br = ww.BoundingRect()?;
            let rect = Rect::new(
                frame.rect.x + br.X.round() as i32,
                frame.rect.y + br.Y.round() as i32,
                br.Width.round().max(1.0) as i32,
                br.Height.round().max(1.0) as i32,
            );
            line_rect = line_rect.union(rect);
            words.push(OcrWord {
                text: word_text,
                rect,
            });
        }

        raw_lines.push(OcrLine {
            text: line_text,
            rect: line_rect,
            words,
        });
    }

    let lines = stitch_ocr_rows(raw_lines);
    let full_text = lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    Ok(OcrResult {
        region: frame.rect,
        text: full_text,
        lines,
        elapsed_us: elapsed_us(start),
        fast_path: None,
    })
}

/// Stitches WinRT OCR column-fragmented lines that share the same visual row back into clean
/// left-to-right, top-to-bottom reading-order lines (~15-30us).
fn stitch_ocr_rows(mut raw: Vec<OcrLine>) -> Vec<OcrLine> {
    if raw.len() <= 1 {
        return raw;
    }

    let mut heights: Vec<i32> = raw
        .iter()
        .map(|l| l.rect.height)
        .filter(|&h| h > 2)
        .collect();
    heights.sort_unstable();
    let median_h = heights.get(heights.len() / 2).copied().unwrap_or(14);
    let row_tol = ((median_h as f32) * 0.55).round().clamp(6.0, 14.0) as i32;

    raw.sort_by_key(|l| (l.rect.y + l.rect.height / 2, l.rect.x));

    let mut rows: Vec<(i32, Vec<OcrLine>)> = Vec::with_capacity(raw.len());
    for line in raw {
        let cy = line.rect.y + line.rect.height / 2;
        if let Some((row_cy, group)) = rows.last_mut() {
            if (cy - *row_cy).abs() <= row_tol {
                let n = group.len() as i32;
                *row_cy = (*row_cy * n + cy) / (n + 1);
                group.push(line);
                continue;
            }
        }
        rows.push((cy, vec![line]));
    }

    let mut stitched = Vec::with_capacity(rows.len());
    for (_, mut group) in rows {
        if group.len() == 1 {
            stitched.push(group.pop().unwrap());
            continue;
        }
        group.sort_by_key(|l| l.rect.x);
        let mut combined_text = String::new();
        let mut combined_rect = Rect::default();
        let mut combined_words = Vec::new();
        for part in group {
            let trimmed = part.text.trim();
            if !trimmed.is_empty() {
                if !combined_text.is_empty() {
                    combined_text.push(' ');
                }
                combined_text.push_str(trimmed);
            }
            combined_rect = combined_rect.union(part.rect);
            combined_words.extend(part.words);
        }
        stitched.push(OcrLine {
            text: combined_text,
            rect: combined_rect,
            words: combined_words,
        });
    }
    stitched
}

/// Normalizes an OCR line for jitter-tolerant comparison by stripping punctuation/spaces
/// and folding common WinRT monospace confusables (`0`/`@` -> `o`, `1`/`i`/`l` -> `l`).
fn ocr_norm_key(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let lc = c.to_ascii_lowercase();
        let mapped = match lc {
            '0' | '@' => 'o',
            '1' | 'i' => 'l',
            'a'..='z' | '2'..='9' => lc,
            _ => continue,
        };
        out.push(mapped);
    }
    out
}

/// Fast bigram Dice similarity check (`min_pct` in `0..=100`) between two normalized OCR lines.
/// Tolerates 1-2 character WinRT glyph jitter (e.g. `14914` vs `1491-1`, `small` vs `smalt`)
/// without confusing genuinely distinct lines.
fn ocr_lines_similar(a: &str, b: &str, min_pct: usize) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let min_l = ab.len().min(bb.len());
    let max_l = ab.len().max(bb.len());
    if max_l < 6 {
        return false;
    }
    if min_l * 100 < max_l * min_pct.saturating_sub(8) {
        return false;
    }
    let na = ab.len() - 1;
    let nb = bb.len() - 1;
    let mut ga: Vec<u16> = Vec::with_capacity(na);
    let mut gb: Vec<u16> = Vec::with_capacity(nb);
    for w in ab.windows(2) {
        ga.push(((w[0] as u16) << 8) | (w[1] as u16));
    }
    for w in bb.windows(2) {
        gb.push(((w[0] as u16) << 8) | (w[1] as u16));
    }
    ga.sort_unstable();
    gb.sort_unstable();
    let mut i = 0usize;
    let mut j = 0usize;
    let mut shared = 0usize;
    while i < ga.len() && j < gb.len() {
        if ga[i] == gb[j] {
            shared += 1;
            i += 1;
            j += 1;
        } else if ga[i] < gb[j] {
            i += 1;
        } else {
            j += 1;
        }
    }
    shared * 200 >= (na + nb) * min_pct
}

/// Extracts ONLY the newly appeared/changed OCR lines relative to `prev`, detecting static top
/// headers and scrolling terminal/log suffix-prefix overlap with OCR-jitter tolerance first,
/// then falling back to counted multiset subtraction so newly repeated lines are NEVER swallowed.
pub fn extract_ocr_diff_lines(prev: &[String], cur: &[String]) -> (Vec<String>, usize) {
    if cur.is_empty() {
        return (Vec::new(), 0);
    }
    if prev.is_empty() {
        return (cur.to_vec(), 0);
    }

    let prev_n: Vec<String> = prev.iter().map(|s| ocr_norm_key(s)).collect();
    let cur_n: Vec<String> = cur.iter().map(|s| ocr_norm_key(s)).collect();

    // 1. Skip any static unchanged top prefix (e.g. window headers or non-scrolling top lines).
    let mut prefix_match = 0usize;
    let min_len = prev_n.len().min(cur_n.len());
    while prefix_match < min_len && ocr_lines_similar(&prev_n[prefix_match], &cur_n[prefix_match], 88) {
        prefix_match += 1;
    }
    if prefix_match == prev_n.len() {
        // Pure append into empty bottom space (or identical screen).
        return (cur[prefix_match..].to_vec(), prefix_match);
    }

    // 2. Scroll-aligned suffix-prefix overlap on the dynamic body after `prefix_match`.
    // First try exact 0-trim boundary alignment; if that misses (e.g. an in-place appended prompt
    // line at the bottom of `prev` or a partially clipped top line in `cur`), try small boundary
    // trims so scrolled-off older lines at the top of `prev` never cancel newly repeated lines at
    // the bottom of `cur` in the unordered fallback.
    let p_rem = &prev_n[prefix_match..];
    let c_rem = &cur_n[prefix_match..];
    let max_k = p_rem.len().min(c_rem.len());
    let mut best_overlap = 0usize;
    for k in (2..=max_k).rev() {
        let matches = p_rem[p_rem.len() - k..]
            .iter()
            .zip(c_rem[..k].iter())
            .filter(|(a, b)| ocr_lines_similar(a, b, 78))
            .count();
        if matches * 10 >= k * 8 {
            best_overlap = k;
            break;
        }
    }

    if best_overlap > 0 {
        let kept = prefix_match + best_overlap;
        return (cur[kept..].to_vec(), kept);
    }

    // Boundary-trimmed scroll alignment (handles mutated/appended last line in `prev` or clipped
    // first line in `cur` during scrolling).
    let mut best_trimmed: Option<(usize, usize)> = None; // (matched_len, cur_cut_idx)
    for p_trim in 0..=2usize.min(p_rem.len()) {
        for c_trim in 0..=2usize.min(c_rem.len()) {
            if p_trim == 0 && c_trim == 0 {
                continue;
            }
            let p_sub = &p_rem[..p_rem.len() - p_trim];
            let c_sub = &c_rem[c_trim..];
            let lim = p_sub.len().min(c_sub.len());
            if lim < 2 {
                continue;
            }
            for k in (2..=lim).rev() {
                if let Some((best_k, _)) = best_trimmed {
                    if k <= best_k {
                        break;
                    }
                }
                let threshold = if k == 2 { 88 } else { 78 };
                let matches = p_sub[p_sub.len() - k..]
                    .iter()
                    .zip(c_sub[..k].iter())
                    .filter(|(a, b)| ocr_lines_similar(a, b, threshold))
                    .count();
                let ok = if k == 2 {
                    matches == 2
                } else {
                    matches * 10 >= k * 8
                };
                if ok {
                    best_trimmed = Some((k, prefix_match + c_trim + k));
                    break;
                }
            }
        }
    }
    if let Some((matched_k, cut)) = best_trimmed {
        return (cur[cut..].to_vec(), prefix_match + matched_k);
    }

    // Single-line boundary overlap after a large scroll jump.
    if !p_rem.is_empty()
        && !c_rem.is_empty()
        && c_rem[0].len() >= 10
        && ocr_lines_similar(p_rem.last().unwrap(), &c_rem[0], 90)
    {
        let kept = prefix_match + 1;
        return (cur[kept..].to_vec(), kept);
    }

    // 3. Non-scrolling fallback: counted multiset subtraction (preserves newly repeated lines!).
    let mut used = vec![false; prev_n.len()];
    for i in 0..prefix_match {
        used[i] = true;
    }
    let mut added = Vec::new();
    for (idx, cn) in cur_n.iter().enumerate().skip(prefix_match) {
        if cn.is_empty() {
            continue;
        }
        // Prefer exact normalized match first, then high-threshold fuzzy match (>= 92%).
        let matched_pos = prev_n
            .iter()
            .enumerate()
            .find(|&(pi, pn)| !used[pi] && pn == cn)
            .or_else(|| {
                prev_n
                    .iter()
                    .enumerate()
                    .find(|&(pi, pn)| !used[pi] && cn.len() >= 12 && ocr_lines_similar(pn, cn, 92))
            })
            .map(|(pi, _)| pi);

        if let Some(pi) = matched_pos {
            used[pi] = true;
        } else {
            added.push(cur[idx].clone());
        }
    }
    (added, prefix_match)
}

/// Computes an ultra-concise delta of newly appeared OCR lines relative to the previous snapshot,
/// detecting scrolling terminal / log overlap first so agents only read fresh lines.
pub fn format_ocr_diff(prev: &[String], cur: &[String]) -> String {
    if cur.is_empty() {
        return "(no OCR text)\n".into();
    }
    if prev.is_empty() {
        let mut out = format!("OCR (+{} lines):\n", cur.len());
        for line in cur {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
        return out;
    }

    let (new_lines, overlap) = extract_ocr_diff_lines(prev, cur);
    if new_lines.is_empty() {
        return "OCR DIFF (no new lines)\n".into();
    }
    let mut out = if overlap > 0 {
        format!(
            "OCR DIFF (+{} new lines, {} unchanged scrolled):\n",
            new_lines.len(),
            overlap
        )
    } else {
        format!("OCR DIFF (+{} changed/new lines):\n", new_lines.len())
    };
    for line in &new_lines {
        out.push_str("+ ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Finds the tightest bounding rectangle matching `query` (case-insensitive) in an OCR result.
/// Prefers an exact/substring word match, then multi-word phrase match across a line.
pub fn find_ocr_text_rect(ocr: &OcrResult, query: &str) -> Option<Rect> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return None;
    }

    // 1. Single-word exact match first
    for line in &ocr.lines {
        for word in &line.words {
            if word.text.to_ascii_lowercase() == q {
                return Some(word.rect);
            }
        }
    }
    // 2. Single-word substring match
    for line in &ocr.lines {
        for word in &line.words {
            if word.text.to_ascii_lowercase().contains(&q) {
                return Some(word.rect);
            }
        }
    }
    // 3. Multi-word phrase match within a line (union only the matching words!)
    let q_tokens: Vec<&str> = q.split_whitespace().collect();
    if q_tokens.len() > 1 {
        for line in &ocr.lines {
            if line.words.len() >= q_tokens.len() {
                for win in line.words.windows(q_tokens.len()) {
                    let matched = win
                        .iter()
                        .zip(q_tokens.iter())
                        .all(|(w, qt)| w.text.to_ascii_lowercase().contains(qt));
                    if matched {
                        let mut union = Rect::default();
                        for w in win {
                            union = union.union(w.rect);
                        }
                        if !union.is_empty() {
                            return Some(union);
                        }
                    }
                }
            }
        }
    }
    // 4. Fallback line-level substring match
    for line in &ocr.lines {
        if line.text.to_ascii_lowercase().contains(&q) && !line.rect.is_empty() {
            return Some(line.rect);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_solid_frame(w: u32, h: u32, bgr: (u8, u8, u8)) -> RawFrame {
        let mut bgra = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            bgra.push(bgr.0);
            bgra.push(bgr.1);
            bgra.push(bgr.2);
            bgra.push(255);
        }
        RawFrame {
            rect: Rect::new(100, 100, w as i32, h as i32),
            width: w,
            height: h,
            bgra,
            seq: 1,
            dirty_rects: Vec::new(),
            backend: "test",
        }
    }

    fn draw_text_bar(frame: &mut RawFrame, x0: usize, y0: usize, bw: usize, bh: usize, seed: u8) {
        let w = frame.width as usize;
        let h = frame.height as usize;
        for y in y0..(y0 + bh).min(h) {
            for x in x0..(x0 + bw).min(w) {
                let i = (y * w + x) * 4;
                frame.bgra[i] = seed.wrapping_add((x as u8).wrapping_mul(7)).wrapping_add((y as u8).wrapping_mul(13));
                frame.bgra[i + 1] = 200u8.wrapping_sub((y as u8).wrapping_mul(5));
                frame.bgra[i + 2] = 240u8.wrapping_sub((x as u8).wrapping_mul(3));
            }
        }
    }

    #[test]
    fn row_stitching_merges_same_visual_line_left_to_right() {
        let raw = vec![
            OcrLine {
                text: "on body>".into(),
                rect: Rect::new(180, 120, 60, 16),
                words: vec![],
            },
            OcrLine {
                text: "<worn".into(),
                rect: Rect::new(110, 121, 50, 15),
                words: vec![],
            },
            OcrLine {
                text: "leather armor".into(),
                rect: Rect::new(280, 119, 100, 16),
                words: vec![],
            },
            OcrLine {
                text: "Next line".into(),
                rect: Rect::new(110, 145, 70, 16),
                words: vec![],
            },
        ];
        let stitched = stitch_ocr_rows(raw);
        assert_eq!(stitched.len(), 2);
        assert_eq!(stitched[0].text, "<worn on body> leather armor");
        assert_eq!(stitched[1].text, "Next line");
    }

    #[test]
    fn detects_vertical_scroll_up_and_down() {
        let mut prev = make_solid_frame(200, 200, (16, 16, 16));
        for row_idx in 0..8 {
            draw_text_bar(&mut prev, 10, 10 + row_idx * 22, 120, 12, (row_idx as u8 + 1) * 29);
        }
        // Build scrolled-up frame shifted by dy = 44px, with fresh content at the bottom.
        let dy = 44usize;
        let mut cur_up = make_solid_frame(200, 200, (16, 16, 16));
        let stride = 200 * 4;
        for y in 0..(200 - dy) {
            cur_up.bgra[y * stride..(y + 1) * stride]
                .copy_from_slice(&prev.bgra[(y + dy) * stride..(y + dy + 1) * stride]);
        }
        draw_text_bar(&mut cur_up, 10, 165, 140, 14, 199);

        let (_, sig_prev) = compute_row_signatures(&prev);
        let (_, sig_up) = compute_row_signatures(&cur_up);
        let scroll = detect_vertical_scroll(&sig_prev, &sig_up);
        assert!(matches!(
            scroll,
            Some(VerticalScroll::Up {
                dy: 44,
                first_mismatch_in_overlap: None,
                ..
            })
        ));

        // Reverse check: scrolling back down by dy = 44px.
        let scroll_down = detect_vertical_scroll(&sig_up, &sig_prev);
        assert!(matches!(
            scroll_down,
            Some(VerticalScroll::Down {
                dy: 44,
                last_mismatch_in_overlap: None,
                ..
            })
        ));

        // Bottom-padded terminal (like WinTin26 with 70px empty bottom margin):
        let mut padded_prev = make_solid_frame(300, 300, (13, 17, 23));
        for row_idx in 0..10 {
            draw_text_bar(&mut padded_prev, 10, 8 + row_idx * 22, 160, 12, (row_idx as u8 + 1) * 23);
        }
        let mut padded_cur = make_solid_frame(300, 300, (13, 17, 23));
        let pstride = 300 * 4;
        let pdy = 66usize;
        for y in 0..(230 - pdy) {
            padded_cur.bgra[y * pstride..(y + 1) * pstride]
                .copy_from_slice(&padded_prev.bgra[(y + pdy) * pstride..(y + pdy + 1) * pstride]);
        }
        for row_idx in 0..3 {
            draw_text_bar(&mut padded_cur, 10, 164 + row_idx * 22, 180, 12, 210 + row_idx as u8 * 17);
        }
        let (_, sp1) = compute_row_signatures(&padded_prev);
        let (_, sp2) = compute_row_signatures(&padded_cur);
        assert!(matches!(
            detect_vertical_scroll(&sp1, &sp2),
            Some(VerticalScroll::Up {
                dy: 66,
                first_mismatch_in_overlap: None,
                ..
            })
        ));
    }

    #[test]
    fn trims_blank_margins_and_detects_empty_surface() {
        let empty = make_solid_frame(400, 200, (13, 17, 23));
        assert_eq!(detect_trimmed_ink_subrect(&empty), Some(None));

        let mut sparse = make_solid_frame(400, 200, (13, 17, 23));
        draw_text_bar(&mut sparse, 20, 40, 100, 20, 77);
        let trimmed = detect_trimmed_ink_subrect(&sparse)
            .expect("should detect trim")
            .expect("should have ink");
        assert!(trimmed.width < 200);
        assert!(trimmed.height < 80);
    }

    #[test]
    fn extract_diff_isolates_only_fresh_scrolled_lines() {
        let prev = vec![
            "line 1".to_string(),
            "line 2".to_string(),
            "Status: Ready>".to_string(),
            "line 4".to_string(),
        ];
        let cur = vec![
            "line 2".to_string(),
            "Status: Ready>".to_string(),
            "line 4".to_string(),
            "Build finished in 1.2s".to_string(),
            "Status: Ready>".to_string(),
        ];
        let (fresh, overlap) = extract_ocr_diff_lines(&prev, &cur);
        assert_eq!(overlap, 3);
        assert_eq!(fresh, vec!["Build finished in 1.2s", "Status: Ready>"]);

        let win = Rect::new(0, 0, 1500, 1000);
        let resolved = crate::types::resolve_effective_ocr_crop(
            None,
            Some([0.01, 0.15, 0.96, 0.73]),
            win,
        )
        .unwrap();
        assert_eq!(resolved, Rect::new(15, 150, 1440, 730));
    }

    #[test]
    fn detects_scroll_up_with_static_header_and_moving_scrollbar() {
        let mut prev = make_solid_frame(400, 320, (13, 17, 23));
        // Static 32px top header bar (tabs / toolbar / divider).
        draw_text_bar(&mut prev, 8, 6, 320, 18, 41);
        // Body lines from y=40..300.
        for row_idx in 0..10 {
            draw_text_bar(&mut prev, 12, 42 + row_idx * 24, 240, 12, (row_idx as u8 + 3) * 19);
        }
        // Moving right-edge scrollbar thumb at x=384..396, y=80..150.
        draw_text_bar(&mut prev, 384, 80, 12, 70, 180);

        let dy = 48usize;
        let mut cur = make_solid_frame(400, 320, (13, 17, 23));
        let stride = 400 * 4;
        // Same static 32px header at top.
        for y in 0..34 {
            cur.bgra[y * stride..(y + 1) * stride]
                .copy_from_slice(&prev.bgra[y * stride..(y + 1) * stride]);
        }
        // Scrolled body shifted up by dy=48 inside [34..320].
        for y in 34..(320 - dy) {
            cur.bgra[y * stride..(y + 1) * stride]
                .copy_from_slice(&prev.bgra[(y + dy) * stride..(y + dy + 1) * stride]);
        }
        // Clear old scrollbar column and draw scrollbar thumb in a DIFFERENT vertical position!
        for y in 34..320 {
            for x in 380..400 {
                let i = (y * 400 + x) * 4;
                cur.bgra[i] = 13;
                cur.bgra[i + 1] = 17;
                cur.bgra[i + 2] = 23;
                cur.bgra[i + 3] = 255;
            }
        }
        draw_text_bar(&mut cur, 384, 175, 12, 70, 210);
        // Two brand-new body lines at the bottom.
        draw_text_bar(&mut cur, 12, 274, 220, 12, 221);
        draw_text_bar(&mut cur, 12, 298, 200, 12, 237);

        let (_, sp) = compute_row_signatures(&prev);
        let (_, sc) = compute_row_signatures(&cur);
        let scroll = detect_vertical_scroll(&sp, &sc);
        match scroll {
            Some(VerticalScroll::Up {
                dy: got_dy,
                static_top,
                first_mismatch_in_overlap,
                ..
            }) => {
                assert_eq!(got_dy, 48);
                assert!(static_top >= 24 && static_top <= 42, "static_top={static_top}");
                assert_eq!(first_mismatch_in_overlap, None);
            }
            other => panic!("Expected scroll_up despite static header + moving scrollbar, got {other:?}"),
        }
    }

    #[test]
    fn extract_diff_handles_ocr_jitter_and_preserves_repeated_lines() {
        // Real-world scroll with OCR digit/glyph jitter on older lines AND a newly repeated bottom event.
        let prev = vec![
            "Header Bar | Session 1".to_string(),
            "A target panics, and attempts to flee.".to_string(),
            "A target leaves south.".to_string(),
            "149H 127V 243C [Hero:V.Good] [target:Good]".to_string(),
            "A small critter scurries in from the north.".to_string(),
            "143H 129V 652X 243C Exits:NS>".to_string(),
        ];
        let cur = vec![
            "Header Bar | Session 1".to_string(),
            "A target leaves south.".to_string(),
            "1491-1 127V 243C [Hero:V.G00d] [target:Good]".to_string(), // jittered!
            "A smalt critter scurries in from the north.".to_string(),   // jittered!
            "14314 129V 652X 243C Exits:NS>".to_string(),                // jittered!
            "A target panics, and attempts to flee.".to_string(),        // NEW duplicate!
            "A target leaves south.".to_string(),                        // NEW duplicate!
        ];
        let (fresh, overlap) = extract_ocr_diff_lines(&prev, &cur);
        assert!(overlap >= 5, "expected static header + 4 jitter-tolerant scrolled lines, got overlap={overlap}");
        assert_eq!(
            fresh,
            vec![
                "A target panics, and attempts to flee.",
                "A target leaves south."
            ]
        );

        // Non-scroll multiset fallback must still surface newly repeated lines and distinguish directions.
        let prev_ns = vec![
            "Error: connection timeout".to_string(),
            "Target leaves north.".to_string(),
        ];
        let cur_ns = vec![
            "Error: connection timeout".to_string(),
            "Error: connection timeout".to_string(),
            "Target leaves south.".to_string(),
        ];
        let (fresh_ns, _) = extract_ocr_diff_lines(&prev_ns, &cur_ns);
        assert_eq!(
            fresh_ns,
            vec!["Error: connection timeout", "Target leaves south."]
        );
    }

    #[test]
    fn sanitizes_control_and_bidi_spoofing_chars_from_ocr_text() {
        let raw = "Hello\u{202E}dlroW\x07\x1B[31m\u{200B}\u{FEFF}\tOK\nLine2";
        assert_eq!(sanitize_ocr_text(raw), "HellodlroW[31m\tOK\nLine2");
    }

    #[test]
    fn extract_diff_preserves_repeated_bottom_line_when_prompt_mutates_in_place() {
        // Simulates a scrolling terminal where an earlier identical status/completion line scrolled
        // off the top AND the previous bottom prompt line was appended to in-place on the same row.
        let prev = vec![
            "Task worker finished successfully!".to_string(),
            "Summary: 0 warnings, 0 errors.".to_string(),
            "Compiling module alpha...".to_string(),
            "Compiling module beta...".to_string(),
            "Linking target binary...".to_string(),
            "Ready>".to_string(),
        ];
        let cur = vec![
            "Compiling module alpha...".to_string(),
            "Compiling module beta...".to_string(),
            "Linking target binary...".to_string(),
            "Ready> run-next".to_string(),
            "Step 2 completed.".to_string(),
            "Task worker finished successfully!".to_string(),
            "Ready>".to_string(),
        ];
        let (fresh, overlap) = extract_ocr_diff_lines(&prev, &cur);
        assert!(overlap >= 3, "expected boundary-trimmed scroll overlap >= 3, got {overlap}");
        assert_eq!(
            fresh,
            vec![
                "Ready> run-next",
                "Step 2 completed.",
                "Task worker finished successfully!",
                "Ready>",
            ]
        );
    }

    #[test]
    fn normalizes_slashed_zero_only_in_numeric_and_hex_contexts() {
        assert_eq!(
            sanitize_ocr_text("13ØV 243ØØX Ø.ØØ% HWND=øx4AØ874 T:4Ø"),
            "130V 24300X 0.00% HWND=0x4A0874 T:40"
        );
        assert_eq!(
            sanitize_ocr_text("Søren visits Øresund in København"),
            "Søren visits Øresund in København"
        );
    }

    #[test]
    fn dark_mode_colored_monospace_ocr_preserves_digits_and_brackets() {
        use windows::Win32::Foundation::RECT;
        use windows::Win32::Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CLEARTYPE_QUALITY, CreateCompatibleDC,
            CreateDIBSection, CreateFontW, CreateSolidBrush, DIB_RGB_COLORS, DT_LEFT, DT_NOCLIP,
            DT_SINGLELINE, DeleteDC, DeleteObject, DrawTextW, FillRect, HDC, SelectObject,
            SetBkMode, SetTextColor, TRANSPARENT,
        };

        let test_lines: [(&str, u32); 4] = [
            ("241H 130V 24300X 0.00% 166C T:44", 0x00999999),
            ("194H 90V 12997X 0.00% 166C T:40", 0x00309030),
            ("PID=24096 HWND=0x4A0874 Status: Ready [5/6] 237H 120V", 0x00C07040),
            ("a small canteen [5] | an iron ration [6] | T:43", 0x00666670),
        ];

        let w = 980i32;
        let row_h = 22i32;
        let h = 24 + (test_lines.len() as i32) * row_h + 24;
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut std::ffi::c_void = ptr::null_mut();
        let bgra = unsafe {
            let hdc = CreateCompatibleDC(HDC::default());
            let hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, None, 0)
                .expect("CreateDIBSection");
            let old_bm = SelectObject(hdc, hbm);
            let bg_brush = CreateSolidBrush(windows::Win32::Foundation::COLORREF(0x0017110D));
            let full_rc = RECT {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            FillRect(hdc, &full_rc, bg_brush);
            let _ = DeleteObject(bg_brush);
            let _ = SetBkMode(hdc, TRANSPARENT);
            let mut face = [0u16; 32];
            for (i, u) in "Consolas".encode_utf16().enumerate() {
                face[i] = u;
            }
            let hfont = CreateFontW(
                -16,
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                0,
                0,
                0,
                CLEARTYPE_QUALITY.0 as u32,
                0x31,
                windows::core::PCWSTR(face.as_ptr()),
            );
            let old_font = SelectObject(hdc, hfont);
            for (idx, (text, colorref)) in test_lines.iter().enumerate() {
                SetTextColor(hdc, windows::Win32::Foundation::COLORREF(*colorref));
                let mut rc = RECT {
                    left: 16,
                    top: 16 + (idx as i32) * row_h,
                    right: w - 16,
                    bottom: 16 + ((idx as i32) + 1) * row_h,
                };
                let mut wide: Vec<u16> = text.encode_utf16().collect();
                let _ = DrawTextW(hdc, &mut wide, &mut rc, DT_LEFT | DT_SINGLELINE | DT_NOCLIP);
            }
            let len = (w as usize) * (h as usize) * 4;
            let mut out = vec![0u8; len];
            ptr::copy_nonoverlapping(bits as *const u8, out.as_mut_ptr(), len);
            SelectObject(hdc, old_font);
            SelectObject(hdc, old_bm);
            let _ = DeleteObject(hfont);
            let _ = DeleteObject(hbm);
            let _ = DeleteDC(hdc);
            out
        };

        let frame = RawFrame {
            bgra,
            width: w as u32,
            height: h as u32,
            rect: Rect::new(0, 0, w, h),
            seq: 0,
            backend: "test",
            dirty_rects: Vec::new(),
        };
        let res = recognize_frame(&frame).expect("WinRT OCR on dark Consolas frame");
        for expected in [
            "241H",
            "130V",
            "24300X",
            "0.00%",
            "194H",
            "90V",
            "12997X",
            "PID=24096",
            "HWND=0x4A0874",
            "237H",
            "120V",
            "[5]",
            "[6]",
        ] {
            assert!(
                res.text.contains(expected),
                "expected dark-mode OCR text to contain '{expected}', got:\n{}",
                res.text
            );
        }
    }
}
