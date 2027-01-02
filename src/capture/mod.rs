pub mod dxgi;
pub mod encode;
pub mod flight_recorder;
pub mod gdi;
pub mod oracle;
pub mod overlay;

use crate::capture::dxgi::DxgiManager;
use crate::capture::encode::{
    RawFrame, compose_contact_sheet, diff_frames_bbox, encode_frame, fast_frame_hash,
};
use crate::capture::gdi::{
    capture_rect_gdi, capture_window_print, copy_cached_dib_pixels, print_window_hash_roi,
};
use crate::types::{
    BurstCaptureOptions, BurstCaptureResult, BurstFrame, PixelProbeResult, Rect, elapsed_us,
};
use anyhow::Result;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Metadata-only polling result from DXGI (zero full-frame CPU transfer).
#[derive(Debug, Clone)]
pub struct PollChange {
    pub changed: bool,
    pub frame_seq: u64,
    pub dirty_rects: Vec<Rect>,
    pub backend: &'static str,
}

/// High-speed unified screen capture engine:
/// - Prefers warm D3D11 + DXGI Desktop Duplication with GPU ROI readback (`CopySubresourceRegion`)
///   and hardware DWM dirty-rect tracking.
/// - Automatically recovers from `DXGI_ERROR_ACCESS_LOST` (UAC, lock screen, mode switch).
/// - Seamlessly falls back to GDI `BitBlt` (and supports `PrintWindow` for occluded apps).
pub struct CaptureEngine {
    dxgi: Mutex<Option<DxgiManager>>,
    frame_seq: AtomicU64,
    last_frame_hash: AtomicU64,
    last_frame: Mutex<Option<RawFrame>>,
    last_dxgi_retry: Mutex<Option<Instant>>,
}

impl CaptureEngine {
    pub fn new() -> Self {
        // Lazy-initialize DXGI Desktop Duplication on first pixel-capture request so
        // zero-pixel UIA sessions never hold an active `IDXGIOutputDuplication` handle
        // (which can trigger DWM/MPO/VRR monitor flashes and wastes GPU memory).
        Self {
            dxgi: Mutex::new(None),
            frame_seq: AtomicU64::new(1),
            last_frame_hash: AtomicU64::new(0),
            last_frame: Mutex::new(None),
            last_dxgi_retry: Mutex::new(None),
        }
    }

    pub fn current_frame_seq(&self) -> u64 {
        self.frame_seq.load(Ordering::Relaxed)
    }

    pub fn last_frame_hash(&self) -> u64 {
        self.last_frame_hash.load(Ordering::Relaxed)
    }

    pub fn backend_name(&self) -> &'static str {
        if self.dxgi.lock().is_some() {
            "dxgi"
        } else if self.last_dxgi_retry.lock().is_none() {
            "lazy"
        } else {
            "gdi"
        }
    }

    fn maybe_reinit_dxgi(&self, guard: &mut Option<DxgiManager>) {
        if guard.is_some() {
            return;
        }
        let mut last_retry = self.last_dxgi_retry.lock();
        if let Some(prev) = *last_retry {
            if prev.elapsed() < Duration::from_secs(15) {
                return;
            }
        }
        let is_first_init = last_retry.is_none();
        *last_retry = Some(Instant::now());
        match DxgiManager::try_new() {
            Ok(mgr) => {
                if is_first_init {
                    debug!(
                        "CaptureEngine lazily initialized DXGI ({} outputs)",
                        mgr.outputs.len()
                    );
                } else {
                    debug!(
                        "Recovered DXGI Desktop Duplication ({} outputs)",
                        mgr.outputs.len()
                    );
                }
                *guard = Some(mgr);
            }
            Err(e) if is_first_init => {
                warn!("DXGI Desktop Duplication unavailable, using GDI fallback: {e}");
            }
            Err(_) => {}
        }
    }

    /// Lightweight change poll using DXGI dirty-rect metadata (no CPU pixel readback!).
    /// Falls back to GDI hash sampling when DXGI is unavailable.
    pub fn poll_change(&self, region: Option<Rect>, timeout_ms: u32) -> PollChange {
        let mut guard = self.dxgi.lock();
        self.maybe_reinit_dxgi(&mut guard);

        if let Some(mgr) = guard.as_mut() {
            let (updated, dirty, access_lost) = mgr.poll_all(region, timeout_ms);
            if access_lost {
                warn!("DXGI access lost during poll; re-initializing");
                *guard = DxgiManager::try_new().ok();
            }
            if updated {
                let seq = self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1;
                return PollChange {
                    changed: true,
                    frame_seq: seq,
                    dirty_rects: dirty,
                    backend: "dxgi",
                };
            }
            return PollChange {
                changed: false,
                frame_seq: self.frame_seq.load(Ordering::Acquire),
                dirty_rects: Vec::new(),
                backend: "dxgi",
            };
        }
        drop(guard);

        // GDI fallback polling: wait briefly then check fast hash on region.
        if timeout_ms > 0 {
            std::thread::sleep(Duration::from_millis((timeout_ms as u64).min(16)));
        }
        if let Some(r) = region {
            if let Ok(bgra) = capture_rect_gdi(r) {
                let h = fast_frame_hash(&bgra);
                let prev = self.last_frame_hash.swap(h, Ordering::AcqRel);
                if prev != 0 && prev != h {
                    let seq = self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1;
                    return PollChange {
                        changed: true,
                        frame_seq: seq,
                        dirty_rects: vec![r],
                        backend: "gdi",
                    };
                }
            }
        }
        PollChange {
            changed: false,
            frame_seq: self.frame_seq.load(Ordering::Acquire),
            dirty_rects: Vec::new(),
            backend: "gdi",
        }
    }

    /// Zero-allocation in-place DXGI ROI hash (~0.4-0.8ms) to verify whether a SwapChain present
    /// actually modified pixels inside `rect` before allocating a full BGRA frame buffer.
    pub fn poll_dxgi_roi_hash(&self, rect: Rect) -> Option<u64> {
        let mut guard = self.dxgi.lock();
        self.maybe_reinit_dxgi(&mut guard);
        if let Some(mgr) = guard.as_mut() {
            match mgr.hash_roi(rect) {
                Ok(h) => return h,
                Err(e) => {
                    warn!("DXGI hash_roi failed ({e}); re-initializing");
                    *guard = DxgiManager::try_new().ok();
                }
            }
        }
        None
    }

    /// Captures any screen-space rectangle `rect` via DXGI ROI readback or GDI fallback.
    pub fn capture_rect(&self, rect: Rect) -> Result<RawFrame> {
        let mut dxgi_result: Option<(Vec<u8>, Vec<Rect>)> = None;

        {
            let mut guard = self.dxgi.lock();
            self.maybe_reinit_dxgi(&mut guard);
            if let Some(mgr) = guard.as_mut() {
                match mgr.capture_rect(rect) {
                    Ok(Some(res)) => dxgi_result = Some(res),
                    Ok(None) => {
                        // DXGI hasn't seen its first desktop present yet on a completely idle monitor;
                        // fall through to GDI for this shot while DXGI keeps listening.
                    }
                    Err(e) => {
                        warn!("DXGI capture failed ({e}), recreating and falling back to GDI");
                        *guard = DxgiManager::try_new().ok();
                    }
                }
            }
        }

        let (bgra, mut dirty_rects, backend) = if let Some((bgra, dirty)) = dxgi_result {
            (bgra, dirty, "dxgi")
        } else {
            let bgra = capture_rect_gdi(rect)?;
            (bgra, Vec::new(), "gdi")
        };

        let hash = fast_frame_hash(&bgra);
        let prev_hash = self.last_frame_hash.swap(hash, Ordering::AcqRel);
        let seq = if prev_hash != hash || !dirty_rects.is_empty() {
            self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.frame_seq.load(Ordering::Acquire)
        };

        let mut frame = RawFrame {
            rect,
            width: rect.width as u32,
            height: rect.height as u32,
            bgra,
            seq,
            dirty_rects: Vec::new(),
            backend,
        };

        // DXGI already provides hardware DWM dirty rects; skip the 7MB frame clone and CPU pixel diff on DXGI!
        if backend != "dxgi" {
            let mut prev_guard = self.last_frame.lock();
            if dirty_rects.is_empty() && prev_hash != hash {
                if let Some(prev) = prev_guard.as_ref() {
                    if prev.rect == frame.rect {
                        let (bbox, _) = diff_frames_bbox(prev, &frame, 4);
                        if let Some(b) = bbox {
                            dirty_rects.push(b);
                        }
                    }
                }
            }
            *prev_guard = Some(frame.clone());
        }
        frame.dirty_rects = dirty_rects;

        Ok(frame)
    }

    /// Captures a specific window directly using `PrintWindow(PW_RENDERFULLCONTENT)` even when occluded.
    pub fn capture_window_occluded(&self, hwnd: u64, window_rect: Rect) -> Result<RawFrame> {
        let bgra = capture_window_print(hwnd, window_rect)?;
        let hash = fast_frame_hash(&bgra);
        let prev_hash = self.last_frame_hash.swap(hash, Ordering::AcqRel);
        let seq = if prev_hash != hash {
            self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.frame_seq.load(Ordering::Acquire)
        };
        Ok(RawFrame {
            rect: window_rect,
            width: window_rect.width as u32,
            height: window_rect.height as u32,
            bgra,
            seq,
            dirty_rects: vec![window_rect],
            backend: "print_window",
        })
    }

    /// Zero-allocation occluded-window `PrintWindow` + in-place ROI hash for high-frequency
    /// settlement polling (ignores pixels outside `roi_rel` such as ticking clocks or button fades).
    pub fn poll_window_occluded_hash(
        &self,
        hwnd: u64,
        window_rect: Rect,
        roi_rel: Option<Rect>,
    ) -> Result<u64> {
        print_window_hash_roi(hwnd, window_rect, roi_rel)
    }

    /// Materializes a `RawFrame` from the already-captured `ReusableDib` surface left hot by
    /// `poll_window_occluded_hash`, optionally copying only `sub_rel` (window-local) to avoid
    /// allocating a full-window buffer when only an OCR crop is needed.
    pub fn extract_cached_occluded_frame(
        &self,
        window_rect: Rect,
        sub_rel: Option<Rect>,
    ) -> Option<RawFrame> {
        let (rel_rect, bgra) = copy_cached_dib_pixels(window_rect.width, window_rect.height, sub_rel)?;
        let hash = fast_frame_hash(&bgra);
        let prev_hash = self.last_frame_hash.swap(hash, Ordering::AcqRel);
        let seq = if prev_hash != hash {
            self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.frame_seq.load(Ordering::Acquire)
        };
        let screen_rect = Rect::new(
            window_rect.x + rel_rect.x,
            window_rect.y + rel_rect.y,
            rel_rect.width,
            rel_rect.height,
        );
        Some(RawFrame {
            rect: screen_rect,
            width: rel_rect.width as u32,
            height: rel_rect.height as u32,
            bgra,
            seq,
            dirty_rects: vec![screen_rect],
            backend: "print_window",
        })
    }

    /// Instant single-pixel RGB probe (reads only a 1x1 ROI via DXGI/GDI).
    pub fn probe_pixel(&self, x: i32, y: i32) -> Result<PixelProbeResult> {
        let start = Instant::now();
        let frame = self.capture_rect(Rect::new(x, y, 1, 1))?;
        let (r, g, b) = frame.pixel_rgb(x, y).unwrap_or((0, 0, 0));
        Ok(PixelProbeResult {
            x,
            y,
            r,
            g,
            b,
            hex: format!("#{:02X}{:02X}{:02X}", r, g, b),
            frame_seq: frame.seq,
            elapsed_us: elapsed_us(start),
        })
    }

    /// Captures a sequence of multiple frames with frame skipping, interval throttling,
    /// change-only filtering, hard time-budget protection, and optional contact-sheet packing.
    pub fn capture_burst(
        &self,
        opts: &BurstCaptureOptions,
        rect: Rect,
        occluded_hwnd: Option<u64>,
    ) -> Result<BurstCaptureResult> {
        let start = Instant::now();
        let target_count = opts.count.clamp(1, 60) as usize;
        let max_dur = Duration::from_millis(opts.max_duration_ms.clamp(20, 30_000));
        let min_interval = Duration::from_millis(opts.interval_ms);

        let mut kept_raw: Vec<(RawFrame, u64, u64, bool)> = Vec::with_capacity(target_count);
        let mut skipped_frames = 0u32;
        let mut skip_counter = 0u32;
        let mut last_kept_hash = 0u64;
        let mut last_capture_at: Option<Instant> = None;
        let mut backend_used = self.backend_name().to_string();

        while kept_raw.len() < target_count {
            if !kept_raw.is_empty() && start.elapsed() >= max_dur {
                break;
            }

            // Respect minimum interval without overshooting max_dur.
            if let Some(prev_at) = last_capture_at {
                if prev_at.elapsed() < min_interval {
                    let rem_interval = min_interval - prev_at.elapsed();
                    let rem_budget = max_dur.saturating_sub(start.elapsed());
                    let wait = rem_interval.min(rem_budget);
                    if wait.is_zero() {
                        break;
                    }
                    // Poll DXGI metadata during wait so we don't miss frame_skip counts.
                    let poll = self.poll_change(Some(rect), wait.as_millis().min(16) as u32);
                    if poll.changed {
                        skip_counter += 1;
                    }
                    continue;
                }
            }

            // If we already have frame 0 and want only changed frames or frame skipping, wait briefly on DXGI.
            if !kept_raw.is_empty() && occluded_hwnd.is_none() && (opts.only_changed || opts.frame_skip > 0) {
                let rem_ms = max_dur.saturating_sub(start.elapsed()).as_millis() as u32;
                if rem_ms == 0 {
                    break;
                }
                let poll = self.poll_change(Some(rect), rem_ms.min(25));
                if !poll.changed {
                    continue;
                }
                if opts.frame_skip > 0 && skip_counter < opts.frame_skip {
                    skip_counter += 1;
                    skipped_frames += 1;
                    continue;
                }
                skip_counter = 0;
            }

            let frame = if let Some(hwnd) = occluded_hwnd {
                self.capture_window_occluded(hwnd, rect)?
            } else {
                self.capture_rect(rect)?
            };
            backend_used = frame.backend.to_string();
            let hash = fast_frame_hash(&frame.bgra);
            let changed = kept_raw.is_empty() || hash != last_kept_hash;

            if !kept_raw.is_empty() && opts.only_changed && !changed {
                skipped_frames += 1;
                last_capture_at = Some(Instant::now());
                continue;
            }

            let offset_ms = start.elapsed().as_millis() as u64;
            last_kept_hash = hash;
            last_capture_at = Some(Instant::now());
            kept_raw.push((frame, offset_ms, hash, changed));
        }

        let mut frames = Vec::with_capacity(kept_raw.len());
        let contact_sheet = if opts.contact_sheet && !kept_raw.is_empty() {
            let labeled: Vec<(RawFrame, String)> = kept_raw
                .iter()
                .enumerate()
                .map(|(i, (f, off, _, _))| (f.clone(), format!("#{} +{}MS", i + 1, off)))
                .collect();
            let sheet_raw = compose_contact_sheet(&labeled, opts.contact_sheet_cols, opts.max_width)?;
            let encoded = encode_frame(&sheet_raw, opts.image_format, opts.jpeg_quality, 0)?;

            for (i, (f, off, hash, changed)) in kept_raw.into_iter().enumerate() {
                frames.push(BurstFrame {
                    index: i,
                    frame_seq: f.seq,
                    offset_ms: off,
                    changed,
                    dirty_rects: f.dirty_rects,
                    hash,
                    image: None,
                });
            }
            Some(encoded)
        } else {
            for (i, (f, off, hash, changed)) in kept_raw.into_iter().enumerate() {
                let encoded = encode_frame(&f, opts.image_format, opts.jpeg_quality, opts.max_width)?;
                frames.push(BurstFrame {
                    index: i,
                    frame_seq: f.seq,
                    offset_ms: off,
                    changed,
                    dirty_rects: f.dirty_rects,
                    hash,
                    image: Some(encoded),
                });
            }
            None
        };

        Ok(BurstCaptureResult {
            capture_rect: rect,
            capture_backend: backend_used,
            requested_count: opts.count,
            captured_count: frames.len(),
            skipped_frames,
            elapsed_us: elapsed_us(start),
            frames,
            contact_sheet,
        })
    }
}
