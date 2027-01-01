use crate::capture::CaptureEngine;
use crate::capture::encode::{RawFrame, compose_contact_sheet, encode_frame};
use crate::dpi::virtual_desktop_rect;
use crate::introspect::events::EventMonitor;
use crate::introspect::windows::get_foreground_window;
use crate::types::{
    FlightFrameMeta, FlightRecorderDump, FlightRecorderOptions, FlightRecorderStatus, ImageFormat,
    Rect, now_unix_ms,
};
use anyhow::Result;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

struct StoredFlightFrame {
    meta: FlightFrameMeta,
    raw: RawFrame,
}

struct FlightState {
    opts: FlightRecorderOptions,
    frames: VecDeque<StoredFlightFrame>,
    total_captured: u64,
    dropped_frames: u64,
    started_at_ms: u64,
    region: Rect,
    last_roi_hash: Option<u64>,
}

/// Retroactive pre-failure Flight Recorder ring buffer.
/// Keeps bounded recent visual frames + trigger labels + WinEvent snapshots in memory using
/// DXGI dirty-rect gating (near-zero idle CPU/VRAM overhead) so an agent can dump the exact
/// visual timeline leading up to a non-deterministic crash, hang, or visual tear.
pub struct FlightRecorder {
    running: Arc<AtomicBool>,
    state: Arc<Mutex<FlightState>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl FlightRecorder {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(FlightState {
                opts: FlightRecorderOptions::default(),
                frames: VecDeque::with_capacity(24),
                total_captured: 0,
                dropped_frames: 0,
                started_at_ms: 0,
                region: virtual_desktop_rect(),
                last_roi_hash: None,
            })),
            worker: Mutex::new(None),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn start(
        &self,
        capture: Arc<CaptureEngine>,
        events: Arc<EventMonitor>,
        opts: FlightRecorderOptions,
    ) -> FlightRecorderStatus {
        self.stop();
        let region = opts.region.unwrap_or_else(virtual_desktop_rect);
        let cap_frames = opts.max_frames.clamp(4, 64);
        let interval_ms = opts.interval_ms.clamp(40, 2000);
        {
            let mut st = self.state.lock();
            st.opts = FlightRecorderOptions {
                max_frames: cap_frames,
                interval_ms,
                max_width: opts.max_width.clamp(320, 1920),
                jpeg_quality: opts.jpeg_quality.clamp(45, 95),
                region: Some(region),
            };
            st.frames.clear();
            st.frames.reserve(cap_frames);
            st.total_captured = 0;
            st.dropped_frames = 0;
            st.started_at_ms = now_unix_ms();
            st.region = region;
            st.last_roi_hash = capture.poll_dxgi_roi_hash(region);
        }

        // Record an immediate baseline frame so even instant failures have a "before" frame.
        self.record_now(&capture, &events, "start", Some(region));

        self.running.store(true, Ordering::Release);
        let run_flag = Arc::clone(&self.running);
        let state_ref = Arc::clone(&self.state);
        let handle = thread::Builder::new()
            .name("cubit-flight-rec".into())
            .spawn(move || {
                let mut last_cap = Instant::now();
                let interval = Duration::from_millis(interval_ms);
                while run_flag.load(Ordering::Acquire) {
                    // Sleep OUTSIDE any CaptureEngine/DXGI lock in responsive <=20ms slices so
                    // stop() returns promptly and foreground observe/step/watch calls are never
                    // blocked on a long AcquireNextFrame timeout held by the recorder thread!
                    let elapsed = last_cap.elapsed();
                    if elapsed < interval {
                        let rem = interval.saturating_sub(elapsed);
                        thread::sleep(rem.min(Duration::from_millis(20)));
                        continue;
                    }
                    if !run_flag.load(Ordering::Acquire) {
                        break;
                    }

                    // Non-blocking zero-allocation ROI hash (~0.5ms mutex hold) avoids stealing
                    // DXGI dirty-rect wait notifications from foreground watchers AND skips
                    // full-frame readback + downscale when the region pixels are unchanged.
                    let changed = if let Some(cur_hash) = capture.poll_dxgi_roi_hash(region) {
                        let mut st = state_ref.lock();
                        if st.last_roi_hash == Some(cur_hash) {
                            false
                        } else {
                            st.last_roi_hash = Some(cur_hash);
                            true
                        }
                    } else {
                        capture.poll_change(Some(region), 0).changed
                    };

                    if !run_flag.load(Ordering::Acquire) {
                        break;
                    }
                    if changed {
                        if let Ok(frame) = capture.capture_rect(region) {
                            let fg = get_foreground_window()
                                .map(|w| format!("0x{:X} \"{}\"", w.hwnd, w.title))
                                .unwrap_or_default();
                            let recent_ev = events
                                .peek_recent(4)
                                .into_iter()
                                .map(|e| format!("{}@0x{:X}", e.kind, e.hwnd))
                                .collect();
                            push_frame(
                                &state_ref,
                                frame,
                                "dirty_poll".into(),
                                fg,
                                recent_ev,
                            );
                        }
                    }
                    last_cap = Instant::now();
                }
            })
            .ok();
        *self.worker.lock() = handle;
        self.status()
    }

    pub fn stop(&self) -> FlightRecorderStatus {
        self.running.store(false, Ordering::Release);
        if let Some(h) = self.worker.lock().take() {
            let _ = h.join();
        }
        self.status()
    }

    /// Opportunistically records a step/anomaly bookmark when the Flight Recorder is armed.
    /// Zero overhead (single relaxed atomic check) when stopped!
    pub fn record_bookmark_if_running(
        &self,
        capture: &CaptureEngine,
        events: &EventMonitor,
        trigger: &str,
    ) {
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        let region = self.state.lock().region;
        self.record_now(capture, events, trigger, Some(region));
    }

    fn record_now(
        &self,
        capture: &CaptureEngine,
        events: &EventMonitor,
        trigger: &str,
        region_override: Option<Rect>,
    ) {
        let region = region_override.unwrap_or_else(|| self.state.lock().region);
        if let Ok(frame) = capture.capture_rect(region) {
            if let Some(h) = capture.poll_dxgi_roi_hash(region) {
                self.state.lock().last_roi_hash = Some(h);
            }
            let fg = get_foreground_window()
                .map(|w| format!("0x{:X} \"{}\"", w.hwnd, w.title))
                .unwrap_or_default();
            let recent_ev = events
                .peek_recent(4)
                .into_iter()
                .map(|e| format!("{}@0x{:X}", e.kind, e.hwnd))
                .collect();
            push_frame(&self.state, frame, trigger.to_string(), fg, recent_ev);
        }
    }

    pub fn status(&self) -> FlightRecorderStatus {
        let st = self.state.lock();
        let span_ms = match (st.frames.front(), st.frames.back()) {
            (Some(a), Some(b)) => b.meta.timestamp_ms.saturating_sub(a.meta.timestamp_ms),
            _ => 0,
        };
        FlightRecorderStatus {
            running: self.running.load(Ordering::Acquire),
            buffered_frames: st.frames.len(),
            max_frames: st.opts.max_frames,
            total_captured: st.total_captured,
            dropped_frames: st.dropped_frames,
            span_ms,
            interval_ms: st.opts.interval_ms,
        }
    }

    pub fn dump(&self, last_n: usize, max_width: u32) -> Result<FlightRecorderDump> {
        let st = self.state.lock();
        let take_n = if last_n == 0 {
            st.frames.len()
        } else {
            last_n.min(st.frames.len())
        };
        let skip_n = st.frames.len().saturating_sub(take_n);
        let slice: Vec<&StoredFlightFrame> = st.frames.iter().skip(skip_n).collect();

        let t0 = slice.first().map(|f| f.meta.timestamp_ms).unwrap_or(0);
        let mut tiles: Vec<(RawFrame, String)> = Vec::with_capacity(slice.len());
        let mut metas: Vec<FlightFrameMeta> = Vec::with_capacity(slice.len());

        for (i, sf) in slice.iter().enumerate() {
            let dt = sf.meta.timestamp_ms.saturating_sub(t0);
            let label = format!("#{} +{}ms {}", i + 1, dt, sf.meta.trigger);
            tiles.push((sf.raw.clone(), label));
            metas.push(sf.meta.clone());
        }

        let target_w = if max_width == 0 { 1440 } else { max_width.clamp(480, 2560) };
        let contact_sheet = if !tiles.is_empty() {
            compose_contact_sheet(&tiles, 0, target_w)
                .ok()
                .and_then(|sheet| encode_frame(&sheet, ImageFormat::Jpeg, st.opts.jpeg_quality, target_w).ok())
        } else {
            None
        };

        let status = FlightRecorderStatus {
            running: self.running.load(Ordering::Acquire),
            buffered_frames: st.frames.len(),
            max_frames: st.opts.max_frames,
            total_captured: st.total_captured,
            dropped_frames: st.dropped_frames,
            span_ms: match (slice.first(), slice.last()) {
                (Some(a), Some(b)) => b.meta.timestamp_ms.saturating_sub(a.meta.timestamp_ms),
                _ => 0,
            },
            interval_ms: st.opts.interval_ms,
        };

        Ok(FlightRecorderDump {
            status,
            frames: metas,
            contact_sheet,
        })
    }
}

impl Drop for FlightRecorder {
    fn drop(&mut self) {
        self.stop();
    }
}

fn push_frame(
    state: &Arc<Mutex<FlightState>>,
    raw: RawFrame,
    trigger: String,
    foreground_window: String,
    recent_events: Vec<String>,
) {
    let mut st = state.lock();
    let max_f = st.opts.max_frames.max(4);
    let downscaled = downscale_bgra_for_ring(&raw, st.opts.max_width.clamp(320, 1280));
    if st.frames.len() >= max_f {
        st.frames.pop_front();
        st.dropped_frames += 1;
    }
    st.total_captured += 1;
    let seq = st.total_captured;
    let meta = FlightFrameMeta {
        index: seq,
        timestamp_ms: now_unix_ms(),
        frame_seq: downscaled.seq,
        trigger,
        foreground_window,
        recent_events,
    };
    st.frames.push_back(StoredFlightFrame {
        meta,
        raw: downscaled,
    });
}

fn downscale_bgra_for_ring(frame: &RawFrame, max_w: u32) -> RawFrame {
    if frame.width <= max_w || frame.width == 0 || frame.height == 0 {
        return frame.clone();
    }
    let dst_w = max_w;
    let dst_h = ((frame.height as f64) * (dst_w as f64 / frame.width as f64))
        .round()
        .max(1.0) as u32;
    let mut out = vec![0u8; (dst_w * dst_h * 4) as usize];
    for dy in 0..dst_h {
        let sy = ((dy as u64 * frame.height as u64) / dst_h as u64) as u32;
        let src_row = (sy * frame.width * 4) as usize;
        let dst_row = (dy * dst_w * 4) as usize;
        for dx in 0..dst_w {
            let sx = ((dx as u64 * frame.width as u64) / dst_w as u64) as u32;
            let si = src_row + (sx * 4) as usize;
            let di = dst_row + (dx * 4) as usize;
            out[di..di + 4].copy_from_slice(&frame.bgra[si..si + 4]);
        }
    }
    RawFrame {
        width: dst_w,
        height: dst_h,
        bgra: out,
        rect: frame.rect,
        seq: frame.seq,
        dirty_rects: frame.dirty_rects.clone(),
        backend: frame.backend,
    }
}
