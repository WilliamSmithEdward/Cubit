use crate::capture::encode::RawFrame;
use crate::types::{OcrLine, OcrResult, OcrWord, Rect, elapsed_us};
use anyhow::{Result, anyhow};
use std::ptr;
use std::time::Instant;
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapBufferAccessMode, BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::OcrEngine;
use windows::Win32::System::WinRT::{IMemoryBufferByteAccess, RO_INIT_MULTITHREADED, RoInitialize};
use windows::core::Interface;

/// Runs native Windows 10/11 WinRT OCR (`Windows.Media.Ocr`) directly on a captured BGRA frame.
/// Zero external binaries or downloads; returns word-level and line-level absolute screen coordinates.
pub fn recognize_frame(frame: &RawFrame) -> Result<OcrResult> {
    let start = Instant::now();
    if frame.width == 0 || frame.height == 0 {
        return Err(anyhow!("Cannot run OCR on empty frame"));
    }

    // Ensure WinRT is initialized on this thread (harmless if already initialized).
    unsafe {
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
    }

    let engine = OcrEngine::TryCreateFromUserProfileLanguages()
        .map_err(|e| anyhow!("Windows OcrEngine unavailable (install a Windows OCR language pack): {e}"))?;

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

    // Single zero-intermediate-allocation memcpy into SoftwareBitmap buffer.
    {
        let buf = bitmap.LockBuffer(BitmapBufferAccessMode::Write)?;
        let reference = buf.CreateReference()?;
        let byte_access: IMemoryBufferByteAccess = reference.cast()?;
        let plane = buf.GetPlaneDescription(0)?;
        let mut dst_ptr: *mut u8 = ptr::null_mut();
        let mut dst_cap: u32 = 0;
        unsafe {
            byte_access.GetBuffer(&mut dst_ptr, &mut dst_cap)?;
            let src_stride = (frame.width as usize) * 4;
            let dst_stride = plane.Stride as usize;
            let h = frame.height as usize;
            if dst_stride == src_stride && (dst_cap as usize) >= frame.bgra.len() {
                ptr::copy_nonoverlapping(frame.bgra.as_ptr(), dst_ptr, frame.bgra.len());
            } else {
                for row in 0..h {
                    let s = frame.bgra.as_ptr().add(row * src_stride);
                    let d = dst_ptr.add(plane.StartIndex as usize + row * dst_stride);
                    ptr::copy_nonoverlapping(s, d, src_stride);
                }
            }
        }
    }

    let win_res = engine.RecognizeAsync(&bitmap)?.get()?;
    let full_text = win_res.Text()?.to_string();
    let win_lines = win_res.Lines()?;
    let line_count = win_lines.Size()?;

    let mut lines = Vec::with_capacity(line_count as usize);
    for li in 0..line_count {
        let wl = win_lines.GetAt(li)?;
        let line_text = wl.Text()?.to_string();
        let win_words = wl.Words()?;
        let word_count = win_words.Size()?;
        let mut words = Vec::with_capacity(word_count as usize);
        let mut line_rect = Rect::default();

        for wi in 0..word_count {
            let ww = win_words.GetAt(wi)?;
            let word_text = ww.Text()?.to_string();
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

        lines.push(OcrLine {
            text: line_text,
            rect: line_rect,
            words,
        });
    }

    Ok(OcrResult {
        region: frame.rect,
        text: full_text,
        lines,
        elapsed_us: elapsed_us(start),
    })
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
