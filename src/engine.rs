use crate::capture::CaptureEngine;
use crate::capture::encode::{RawFrame, compose_contact_sheet, encode_frame, fast_frame_hash};
use crate::capture::flight_recorder::FlightRecorder;
use crate::capture::oracle::{audit_snapshot_surfaces, detect_orphaned_overlays};
use crate::capture::overlay::{draw_grid_overlay, draw_som_overlay};
use crate::dpi::{init_dpi_awareness, precise_sleep};
use crate::input::InputController;
use crate::introspect::events::EventMonitor;
use crate::introspect::forensics::ProcessForensicsTracker;
use crate::introspect::ocr::{
    OcrFrameCache, extract_ocr_diff_lines, find_ocr_text_rect, format_ocr_diff, recognize_frame,
    recognize_frame_incremental,
};
use crate::introspect::resolve_observe_target;
use crate::introspect::uia::{
    ElementInspection, UiaClient, UiaPatternAction, UiaQueryOptions, ax_tree_signature,
    format_ax_compact, format_ax_diff, format_eval_digest,
};
use crate::introspect::win32_fast::{
    Win32FastIntrospector, match_selector_in_nodes, query_trackbar_info,
};
use crate::introspect::windows::{
    find_window_by_title, focus_window_hwnd, get_cursor_state, get_foreground_window,
    is_current_process_elevated, list_monitors, list_windows,
};
use crate::script::{ScriptRequest, ScriptResult, run_script};
use crate::types::{
    Action, ActionOutcome, ActionTarget, AxFormat, AxNode, AxTreeSnapshot, BurstCaptureOptions,
    BurstCaptureResult, DesktopEvent, Diagnostics, ElementSelector, FlightRecorderDump,
    FlightRecorderOptions, FlightRecorderStatus, GuardrailsConfig, ImageFormat, IntrospectMode,
    MonitorInfo, ObserveOptions, ObserveResult, ObserveTarget, OcrResult, OverlayMode,
    PixelProbeResult, Point, Rect, ReflexTriggerEvent, SettleOptions, StepRequest, StepResult,
    TimingBreakdown, UiaNodeValue, VisualAnomaly, WaitCondition, WaitResult, WatchRequest,
    WatchResult, WindowInfo, WorkspaceObserveOptions, WorkspaceObserveResult, WorkspaceStepRequest,
    WorkspaceStepResult, WorkspaceWatchEvent, WorkspaceWatchRequest, WorkspaceWatchResult,
    WorkspaceWindowEntry, elapsed_us, now_unix_ms, resolve_effective_ocr_crop,
};
use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Core high-speed engine coordinating warm DXGI capture, MTA UIA, native WinRT OCR,
/// live WinEvent hooks, SendInput control, process forensics, visual oracle, Flight Recorder,
/// event-driven settlement, and anti-stall diagnostics.
pub struct CubitEngine {
    pub capture: Arc<CaptureEngine>,
    pub win32_fast: Win32FastIntrospector,
    pub uia: UiaClient,
    pub events: Arc<EventMonitor>,
    pub forensics: Arc<ProcessForensicsTracker>,
    pub flight_recorder: FlightRecorder,
    pub input: InputController,
    last_ax: Mutex<Option<AxTreeSnapshot>>,
    last_ax_sig: AtomicU64,
    last_workspace_ax: Mutex<HashMap<u64, (WindowInfo, AxTreeSnapshot)>>,
    last_ocr_lines: Mutex<HashMap<u64, Vec<String>>>,
    last_uia_value_lines: Mutex<HashMap<(u64, String), Vec<String>>>,
    last_visual_controls: Mutex<HashMap<String, (u64, Point)>>,
    last_ocr_cache: Mutex<HashMap<u64, OcrFrameCache>>,
    no_op_streak: AtomicU32,
    self_elevated: bool,
}

impl CubitEngine {
    pub fn new() -> Self {
        init_dpi_awareness();
        let forensics = Arc::new(ProcessForensicsTracker::new());
        Self {
            capture: Arc::new(CaptureEngine::new()),
            win32_fast: Win32FastIntrospector::new(),
            uia: UiaClient::new(),
            events: Arc::new(EventMonitor::start()),
            input: InputController::new_with_forensics(Arc::clone(&forensics)),
            forensics,
            flight_recorder: FlightRecorder::new(),
            last_ax: Mutex::new(None),
            last_ax_sig: AtomicU64::new(0),
            last_workspace_ax: Mutex::new(HashMap::new()),
            last_ocr_lines: Mutex::new(HashMap::new()),
            last_uia_value_lines: Mutex::new(HashMap::new()),
            last_visual_controls: Mutex::new(HashMap::new()),
            last_ocr_cache: Mutex::new(HashMap::new()),
            no_op_streak: AtomicU32::new(0),
            self_elevated: is_current_process_elevated(),
        }
    }

    pub fn flight_recorder_start(&self, opts: FlightRecorderOptions) -> FlightRecorderStatus {
        self.flight_recorder
            .start(Arc::clone(&self.capture), Arc::clone(&self.events), opts)
    }

    pub fn flight_recorder_stop(&self) -> FlightRecorderStatus {
        self.flight_recorder.stop()
    }

    pub fn flight_recorder_status(&self) -> FlightRecorderStatus {
        self.flight_recorder.status()
    }

    pub fn flight_recorder_dump(&self, last_n: usize, max_width: u32) -> Result<FlightRecorderDump> {
        self.flight_recorder.dump(last_n, max_width)
    }

    pub fn run_script(&self, req: &ScriptRequest) -> Result<ScriptResult> {
        run_script(self, req)
    }

    /// Resolves all candidate live root HWNDs for `ElementSelector` in Z-order (front-to-back).
    /// Crucial for multi-window single-PID processes like `EXCEL.EXE` + `VBE` + floating `Object Browser`
    /// where multiple top-level windows share one PID!
    fn resolve_selector_candidate_hwnds(&self, sel: &ElementSelector) -> Vec<u64> {
        if let Some(h) = sel.hwnd.filter(|&h| h != 0) {
            let valid = unsafe {
                windows::Win32::UI::WindowsAndMessaging::IsWindow(
                    windows::Win32::Foundation::HWND(h as *mut std::ffi::c_void),
                )
                .as_bool()
            };
            if valid {
                return vec![h];
            }
        }
        let has_win_filter = sel.pid.is_some()
            || sel.process_name.is_some()
            || sel.window_title_contains.is_some();
        if has_win_filter {
            let tq = sel
                .window_title_contains
                .as_ref()
                .map(|s| s.to_ascii_lowercase());
            let pq = sel
                .process_name
                .as_ref()
                .map(|s| s.to_ascii_lowercase());

            let mut out = Vec::with_capacity(4);
            if pq.is_none() {
                if let Some((fg_h, fg_p)) = crate::introspect::windows::fast_foreground_hwnd_pid() {
                    let pid_ok = sel.pid.map(|p| fg_p == p).unwrap_or(true);
                    if pid_ok {
                        let title_ok = match &tq {
                            Some(q) => crate::introspect::windows::get_window_title(
                                windows::Win32::Foundation::HWND(fg_h as *mut std::ffi::c_void),
                            )
                            .to_ascii_lowercase()
                            .contains(q),
                            None => true,
                        };
                        if title_ok {
                            out.push(fg_h);
                        }
                    }
                }
            }

            for w in list_windows() {
                if out.contains(&w.hwnd) {
                    continue;
                }
                let pid_ok = sel.pid.map(|p| w.pid == p).unwrap_or(true);
                let p_ok = pq
                    .as_ref()
                    .map(|q| w.process_name.to_ascii_lowercase().contains(q))
                    .unwrap_or(true);
                let t_ok = tq
                    .as_ref()
                    .map(|q| w.title.to_ascii_lowercase().contains(q))
                    .unwrap_or(true);
                if pid_ok && p_ok && t_ok {
                    out.push(w.hwnd);
                }
            }
            return out;
        }
        crate::introspect::windows::fast_foreground_hwnd_pid()
            .map(|(h, _)| vec![h])
            .unwrap_or_default()
    }

    fn resolve_selector_root_hwnd(&self, sel: &ElementSelector) -> u64 {
        self.resolve_selector_candidate_hwnds(sel)
            .into_iter()
            .next()
            .unwrap_or(0)
    }

    /// Resolves a semantic `ElementSelector` live using Tier-0 Win32 fast-path (<0.5ms)
    /// plus embedded composited island splicing / cached COM UIA across all matching process windows,
    /// honoring optional `wait_ready_ms`!
    pub fn find_element_by_selector(&self, sel: &ElementSelector) -> Result<Option<AxNode>> {
        let deadline = if sel.wait_ready_ms > 0 {
            Some(Instant::now() + Duration::from_millis(sel.wait_ready_ms.min(10_000)))
        } else {
            None
        };
        let has_win_filter = sel.pid.is_some()
            || sel.process_name.is_some()
            || sel.window_title_contains.is_some();
        loop {
            let candidates = self.resolve_selector_candidate_hwnds(sel);
            for hwnd in &candidates {
                let mut islands = Vec::new();
                let mut next_ref = 1usize;
                let mut fast_matched = false;
                if *hwnd != 0 {
                    if let Ok(Some((snap, isl, nr))) =
                        self.win32_fast.try_snapshot_readonly(*hwnd, 500, false, false)
                    {
                        fast_matched = true;
                        islands = isl;
                        next_ref = nr;
                        if let Some(node) = match_selector_in_nodes(&snap.nodes, sel) {
                            return Ok(Some(node));
                        }
                    }
                }
                if fast_matched && !islands.is_empty() {
                    let mut cur_ref = 900_000usize + next_ref;
                    for isl_hwnd in islands {
                        if let Ok(isl_snap) = self.uia.snapshot(
                            UiaQueryOptions {
                                root_hwnd: isl_hwnd,
                                max_depth: 10,
                                max_nodes: 250,
                                budget_ms: 60,
                                include_offscreen: false,
                                start_ref_index: cur_ref,
                                merge_generation: true,
                            },
                            350,
                        ) {
                            cur_ref += isl_snap.nodes.len();
                            if let Some(node) = match_selector_in_nodes(&isl_snap.nodes, sel) {
                                return Ok(Some(node));
                            }
                        }
                    }
                } else if !fast_matched && *hwnd != 0 {
                    if let Ok(snap) = self.uia.snapshot(
                        UiaQueryOptions {
                            root_hwnd: *hwnd,
                            max_depth: 10,
                            max_nodes: 350,
                            budget_ms: 80,
                            include_offscreen: false,
                            start_ref_index: 1,
                            merge_generation: false,
                        },
                        450,
                    ) {
                        if let Some(node) = match_selector_in_nodes(&snap.nodes, sel) {
                            return Ok(Some(node));
                        }
                    }
                }
            }
            if candidates.is_empty() && !has_win_filter {
                if let Ok(snap) = self.uia.snapshot(
                    UiaQueryOptions {
                        root_hwnd: 0,
                        max_depth: 10,
                        max_nodes: 350,
                        budget_ms: 80,
                        include_offscreen: false,
                        start_ref_index: 1,
                        merge_generation: false,
                    },
                    450,
                ) {
                    if let Some(node) = match_selector_in_nodes(&snap.nodes, sel) {
                        return Ok(Some(node));
                    }
                }
            }
            match deadline {
                Some(dl) if Instant::now() < dl => precise_sleep(Duration::from_millis(2)),
                _ => return Ok(None),
            }
        }
    }

    pub fn list_monitors(&self) -> Vec<MonitorInfo> {
        list_monitors()
    }

    pub fn list_windows(&self) -> Vec<WindowInfo> {
        let all = list_windows();
        let cfg = self.input.get_guardrails();
        if cfg.restrict_observe_to_authorized && self.input.has_explicit_guardrails() {
            all.into_iter()
                .filter(|w| self.input.is_hwnd_authorized(w.hwnd))
                .collect()
        } else {
            all
        }
    }

    pub fn get_guardrails(&self) -> GuardrailsConfig {
        self.input.get_guardrails()
    }

    pub fn is_guardrails_locked(&self) -> bool {
        self.input.is_guardrails_locked()
    }

    pub fn lock_guardrails(&self) {
        self.input.lock_guardrails();
    }

    pub fn try_set_guardrails(&self, cfg: GuardrailsConfig) -> Result<GuardrailsConfig> {
        self.input.set_guardrails(cfg)
    }

    pub fn set_guardrails(&self, cfg: GuardrailsConfig) {
        let _ = self.input.set_guardrails(cfg);
    }

    fn enforce_observe_authorized(
        &self,
        target: &ObserveTarget,
        resolved_hwnd: u64,
        action_label: &str,
    ) -> Result<()> {
        let cfg = self.input.get_guardrails();
        if !cfg.restrict_observe_to_authorized || !self.input.has_explicit_guardrails() {
            return Ok(());
        }
        if matches!(
            target,
            ObserveTarget::Desktop | ObserveTarget::Monitor { .. } | ObserveTarget::Rect { .. }
        ) {
            return Err(anyhow!(
                "Guardrail blocked {action_label}: desktop/monitor/raw-rect observation is disabled (restrict_observe_to_authorized=true)"
            ));
        }
        let _ = self.input.enforce_window_authorized(resolved_hwnd, action_label)?;
        Ok(())
    }

    fn filter_events_if_restricted(&self, events: Vec<DesktopEvent>) -> Vec<DesktopEvent> {
        let cfg = self.input.get_guardrails();
        if !cfg.restrict_observe_to_authorized || !self.input.has_explicit_guardrails() {
            return events;
        }
        events
            .into_iter()
            .filter(|e| self.input.is_pid_authorized(e.pid) || self.input.is_hwnd_authorized(e.hwnd))
            .collect()
    }

    pub fn recent_events(&self, limit: usize, clear: bool) -> Vec<DesktopEvent> {
        let evs = self.events.peek_recent(limit);
        if clear {
            self.events.clear();
        }
        self.filter_events_if_restricted(evs)
    }

    pub fn probe_pixel(&self, x: i32, y: i32) -> Result<PixelProbeResult> {
        let cfg = self.input.get_guardrails();
        if cfg.restrict_observe_to_authorized && self.input.has_explicit_guardrails() {
            let hwnd = crate::introspect::windows::auth_info_at_point(Point::new(x, y))
                .map(|i| i.root_hwnd)
                .unwrap_or(0);
            let _ = self.input.enforce_window_authorized(hwnd, "pixel_probe")?;
        }
        self.capture.probe_pixel(x, y)
    }

    pub fn inspect_point(&self, pt: Point) -> Result<ElementInspection> {
        let cfg = self.input.get_guardrails();
        if cfg.restrict_observe_to_authorized && self.input.has_explicit_guardrails() {
            let hwnd = crate::introspect::windows::auth_info_at_point(pt)
                .map(|i| i.root_hwnd)
                .unwrap_or(0);
            let _ = self.input.enforce_window_authorized(hwnd, "inspect_point")?;
        }
        self.uia.inspect_point(pt, 800)
    }

    pub fn inspect_ref(&self, ref_id: &str) -> Result<ElementInspection> {
        let cfg = self.input.get_guardrails();
        if cfg.restrict_observe_to_authorized && self.input.has_explicit_guardrails() {
            let hwnd = self.resolve_ref_hwnd(ref_id)?;
            let _ = self.input.enforce_window_authorized(hwnd, "inspect_ref")?;
        }
        self.uia.inspect_ref(ref_id, 800)
    }

    /// Runs native Windows OCR on the requested target (active window, monitor, desktop, or rect).
    pub fn ocr_target(&self, target: &ObserveTarget, occluded: bool) -> Result<OcrResult> {
        let resolved = resolve_observe_target(target, &self.uia)?;
        self.enforce_observe_authorized(target, resolved.target_hwnd, "ocr")?;
        let frame = if occluded && resolved.target_hwnd != 0 {
            self.capture
                .capture_window_occluded(resolved.target_hwnd, resolved.capture_rect)?
        } else {
            self.capture.capture_rect(resolved.capture_rect)?
        };
        recognize_frame(&frame)
    }

    /// Multi-frame burst / sequence capture with frame skipping, change-only filtering, and contact sheets.
    pub fn capture_burst(&self, opts: &BurstCaptureOptions) -> Result<BurstCaptureResult> {
        let resolved = resolve_observe_target(&opts.target, &self.uia)?;
        self.enforce_observe_authorized(&opts.target, resolved.target_hwnd, "capture_burst")?;
        let occluded_hwnd = if opts.capture_occluded_window && resolved.target_hwnd != 0 {
            Some(resolved.target_hwnd)
        } else {
            None
        };
        self.capture
            .capture_burst(opts, resolved.capture_rect, occluded_hwnd)
    }

    /// Deep, parallel multi-modal screen introspection:
    /// runs GPU screen capture and cached MTA UIA concurrently, adds optional SoM/grid overlays,
    /// fast BGRA->JPEG/PNG encoding, native OCR (with reading-order stitching, ROI crop, and
    /// incremental diff), auto-occluded PrintWindow fallback, and anti-stall diagnostics.
    pub fn observe(&self, opts: &ObserveOptions) -> Result<ObserveResult> {
        self.observe_inner(opts, None, false, None, None)
    }

    /// Checks 5 inset points (center + 4 corners) of `roi` (~8us total) so partial overlap along
    /// any edge of the target ROI immediately switches capture from DXGI to occluded `PrintWindow`
    /// rather than leaking pixels from an overlapping neighbor window.
    fn is_window_roi_occluded(target_hwnd: u64, roi: Rect) -> bool {
        if target_hwnd == 0 || roi.is_empty() {
            return false;
        }
        let dx = (roi.width / 10).clamp(4, 32).min((roi.width / 2).max(1));
        let dy = (roi.height / 10).clamp(4, 32).min((roi.height / 2).max(1));
        let pts = [
            roi.center(),
            Point::new(roi.x + dx, roi.y + dy),
            Point::new(roi.right() - 1 - dx, roi.y + dy),
            Point::new(roi.x + dx, roi.bottom() - 1 - dy),
            Point::new(roi.right() - 1 - dx, roi.bottom() - 1 - dy),
        ];
        for pt in pts {
            if let Some((top_hwnd, _)) =
                crate::introspect::windows::fast_top_window_hwnd_pid_at_point(pt)
            {
                if top_hwnd != target_hwnd {
                    return true;
                }
            }
        }
        false
    }

    fn observe_inner(
        &self,
        opts: &ObserveOptions,
        prefetched_frame: Option<(RawFrame, u64)>,
        prefetched_is_ocr_crop: bool,
        prefetched_ocr: Option<(OcrResult, u64)>,
        mut prefetched_uia_value: Option<(String, UiaNodeValue)>,
    ) -> Result<ObserveResult> {
        let total_start = Instant::now();
        let mut timing = TimingBreakdown::default();
        let mut diagnostics = Diagnostics {
            no_op_streak: self.no_op_streak.load(Ordering::Relaxed),
            ..Default::default()
        };

        let resolved = resolve_observe_target(&opts.target, &self.uia)?;
        self.enforce_observe_authorized(&opts.target, resolved.target_hwnd, "observe")?;
        let capture_rect = resolved.capture_rect;
        let target_hwnd = resolved.target_hwnd;
        let active_window = resolved.target_window.clone();

        if let Some(win) = &active_window {
            if win.is_hung {
                diagnostics.target_window_hung = true;
                diagnostics.warnings.push(format!(
                    "Target window \"{}\" (0x{:X}) appears HUNG (IsHungAppWindow=true); skipping blocking UIA",
                    win.title, win.hwnd
                ));
            }
            if win.is_minimized {
                diagnostics.warnings.push(format!(
                    "Target window \"{}\" (0x{:X}) is MINIMIZED (IsIconic=true); restore via EnsureFocus before interacting",
                    win.title, win.hwnd
                ));
            }
            if win.is_elevated == Some(true) && !self.self_elevated {
                diagnostics.target_window_elevated = true;
                diagnostics.warnings.push(format!(
                    "Target window \"{}\" (PID {}) is elevated (Admin/UIPI); SendInput from non-elevated Cubit will be ignored by Windows",
                    win.title, win.pid
                ));
            }
        }

        let need_pixels = opts.include_image
            || opts.include_ocr
            || opts.detect_visual_controls
            || (opts.auto_ocr_fallback && (opts.include_uia || diagnostics.target_window_hung));
        let want_uia = opts.include_uia
            && !diagnostics.target_window_hung
            && !active_window.as_ref().map(|w| w.is_minimized).unwrap_or(false);

        // Run Screen Capture and Cached UIA Traversal IN PARALLEL so total latency = max(capture, uia)!
        // Skip SendMessageTimeoutW responsiveness check when neither pixel capture nor full UIA tree is requested.
        let target_responsive = target_hwnd == 0
            || (!need_pixels && !want_uia)
            || (!diagnostics.target_window_hung
                && crate::introspect::windows::is_window_responsive(target_hwnd, 25));
        if target_hwnd != 0 && (need_pixels || want_uia) && !target_responsive {
            diagnostics.target_window_hung = true;
            diagnostics.warnings.push(format!(
                "Target window 0x{:X} UI message pump is BLOCKED/UNRESPONSIVE (inspected via non-blocking kernel/DWM path)",
                target_hwnd
            ));
        }

        // Auto-detect occluded target windows when explicitly targeting a specific window so agents
        // never accidentally OCR or inspect an unrelated window covering their target!
        let explicit_window_target = matches!(
            opts.target,
            ObserveTarget::WindowHwnd { .. }
                | ObserveTarget::WindowTitle { .. }
                | ObserveTarget::ProcessName { .. }
        );
        let eff_ocr_crop = opts.effective_ocr_crop(capture_rect);
        let check_roi = if !opts.include_image {
            eff_ocr_crop
                .and_then(|rel| {
                    if rel.is_empty() {
                        return None;
                    }
                    capture_rect.intersect(Rect::new(
                        capture_rect.x + rel.x.max(0),
                        capture_rect.y + rel.y.max(0),
                        rel.width,
                        rel.height,
                    ))
                })
                .unwrap_or(capture_rect)
        } else {
            capture_rect
        };
        let use_occluded_capture = need_pixels
            && target_hwnd != 0
            && target_responsive
            && (opts.capture_occluded_window
                || (explicit_window_target && Self::is_window_roi_occluded(target_hwnd, check_roi)));

        let dxgi_direct_ocr_roi =
            if !use_occluded_capture && !opts.include_image && prefetched_frame.is_none() {
                eff_ocr_crop.and_then(|rel| {
                    if rel.is_empty() {
                        return None;
                    }
                    capture_rect.intersect(Rect::new(
                        capture_rect.x + rel.x.max(0),
                        capture_rect.y + rel.y.max(0),
                        rel.width,
                        rel.height,
                    ))
                })
            } else {
                None
            };

        let mut prefetched_opt = prefetched_frame;
        let (cap_res, cap_us, uia_res, uia_us) = thread::scope(|s| {
            let cap_handle = if need_pixels && prefetched_opt.is_none() {
                Some(s.spawn(|| {
                    let t0 = Instant::now();
                    // Never invoke PrintWindow (WM_PRINT) on an unresponsive UI thread; fall back to DWM/DXGI capture_rect!
                    let r = if use_occluded_capture {
                        self.capture
                            .capture_window_occluded(target_hwnd, capture_rect)
                    } else {
                        self.capture
                            .capture_rect(dxgi_direct_ocr_roi.unwrap_or(capture_rect))
                    };
                    (r, elapsed_us(t0))
                }))
            } else {
                None
            };

            let uia_handle = if want_uia {
                let mode = opts.introspect_mode;
                let max_nodes = opts.uia_max_nodes.clamp(10, 1500);
                let include_offscreen = opts.include_offscreen;
                let uia_opts = UiaQueryOptions {
                    root_hwnd: target_hwnd,
                    max_depth: opts.uia_max_depth.clamp(1, 20),
                    max_nodes,
                    budget_ms: opts.uia_budget_ms.clamp(10, 3000),
                    include_offscreen,
                    start_ref_index: 1,
                    merge_generation: false,
                };
                // Hard watchdog gives a small grace margin above budget_ms so it NEVER hangs!
                let hard_timeout = uia_opts.budget_ms.saturating_add(350);
                Some(s.spawn(move || {
                    let t0 = Instant::now();
                    self.win32_fast.begin_generation();
                    // Tier-0 native Win32 fast-path (~0.2-0.6ms) + automatic UIA splicing for embedded
                    // composited islands (such as WebView2/Monaco hosted inside a native Win32 VBE window!).
                    if matches!(mode, IntrospectMode::Auto | IntrospectMode::Win32Fast)
                        && target_hwnd != 0
                    {
                        let force = matches!(mode, IntrospectMode::Win32Fast);
                        match self.win32_fast.try_snapshot_with_offset(
                            target_hwnd,
                            max_nodes,
                            include_offscreen,
                            force,
                            1,
                            true,
                        ) {
                            Ok(Some((mut snap, islands, mut next_ref))) => {
                                let pump_blocked = snap
                                    .nodes
                                    .first()
                                    .and_then(|n| n.expand_state.as_deref())
                                    == Some("message_pump:blocked");
                                let mut backend_tag = if pump_blocked {
                                    "win32_fast(pump_blocked)"
                                } else {
                                    "win32_fast"
                                };
                                if !pump_blocked
                                    && !force
                                    && !islands.is_empty()
                                    && snap.nodes.len() < max_nodes as usize
                                {
                                    let mut first_isl = true;
                                    for isl_hwnd in islands {
                                        let rem_nodes = (max_nodes as usize)
                                            .saturating_sub(snap.nodes.len())
                                            .max(10) as u32;
                                        if let Ok(isl_snap) = self.snapshot_uia_island(
                                            UiaQueryOptions {
                                                root_hwnd: isl_hwnd,
                                                max_depth: uia_opts.max_depth,
                                                max_nodes: rem_nodes,
                                                budget_ms: uia_opts.budget_ms,
                                                include_offscreen,
                                                start_ref_index: next_ref,
                                                merge_generation: !first_isl,
                                            },
                                            hard_timeout,
                                        ) {
                                            first_isl = false;
                                            snap.total_visited += isl_snap.total_visited;
                                            snap.truncated |= isl_snap.truncated;
                                            let already_has_root = snap.nodes.iter().any(|x| x.hwnd == isl_hwnd);
                                            for mut n in isl_snap.nodes {
                                                if n.ref_id.is_some() {
                                                    next_ref += 1;
                                                }
                                                if n.depth == 0 && already_has_root && n.hwnd == isl_hwnd {
                                                    continue;
                                                }
                                                n.depth = n.depth.saturating_add(1);
                                                snap.nodes.push(n);
                                                if snap.nodes.len() >= max_nodes as usize {
                                                    snap.truncated = true;
                                                    break;
                                                }
                                            }
                                            backend_tag = "win32_fast+uia_island";
                                        }
                                        if snap.nodes.len() >= max_nodes as usize {
                                            break;
                                        }
                                    }
                                    snap.elapsed_us = elapsed_us(t0);
                                }
                                return (Ok((snap, backend_tag)), elapsed_us(t0));
                            }
                            Ok(None) if !force => {}
                            Ok(None) => {
                                return (
                                    Err(anyhow!("win32_fast found no native child controls")),
                                    elapsed_us(t0),
                                );
                            }
                            Err(e) if force => return (Err(e), elapsed_us(t0)),
                            Err(_) => {}
                        }
                    }
                    // Tier-1 Single-RPC Subtree / budgeted MTA COM UIA (skip if message pump is blocked!)
                    if !target_responsive {
                        return (
                            Err(anyhow!(
                                "Skipped COM UIA because HWND 0x{:X} UI message pump is blocked",
                                target_hwnd
                            )),
                            elapsed_us(t0),
                        );
                    }
                    let r = self
                        .uia
                        .snapshot(uia_opts, hard_timeout)
                        .map(|s| (s, "uia"));
                    (r, elapsed_us(t0))
                }))
            } else {
                None
            };

            let (cap_res, cap_us) = match cap_handle {
                Some(h) => match h.join() {
                    Ok((r, us)) => (Some(r), us),
                    Err(_) => (Some(Err(anyhow!("capture worker panicked"))), 0),
                },
                None => (None, 0),
            };
            let (uia_res, uia_us) = match uia_handle {
                Some(h) => match h.join() {
                    Ok((r, us)) => (Some(r), us),
                    Err(_) => (Some(Err(anyhow!("uia worker panicked"))), 0),
                },
                None => (None, 0),
            };

            (cap_res, cap_us, uia_res, uia_us)
        });

        let (mut raw_frame, final_cap_us): (Option<RawFrame>, u64) =
            if let Some((pf, pf_us)) = prefetched_opt.take() {
                (Some(pf), pf_us)
            } else {
                match cap_res {
                    Some(Ok(f)) => (Some(f), cap_us),
                    Some(Err(e)) => {
                        diagnostics.warnings.push(format!("Screen capture error: {e}"));
                        (None, cap_us)
                    }
                    None => (None, cap_us),
                }
            };
        timing.capture_us = final_cap_us;
        timing.uia_us = uia_us;

        let (ax_snapshot, introspect_backend): (Option<AxTreeSnapshot>, Option<String>) =
            match uia_res {
                Some(Ok((snap, backend))) => (Some(snap), Some(backend.to_string())),
                Some(Err(e)) => {
                    let msg = e.to_string();
                    if msg.contains("timeout") || msg.contains("timed out") {
                        diagnostics.uia_timed_out = true;
                    }
                    diagnostics.warnings.push(format!("UIA skipped/fallback: {msg}"));
                    (None, None)
                }
                None => (None, None),
            };

        // Determine frame change & dirty rects.
        let frame_seq = raw_frame
            .as_ref()
            .map(|f| f.seq)
            .unwrap_or_else(|| self.capture.current_frame_seq());
        let frame_changed = opts
            .since_frame_seq
            .map(|since| frame_seq != since)
            .unwrap_or(true);
        let dirty_rects = raw_frame
            .as_ref()
            .map(|f| f.dirty_rects.clone())
            .unwrap_or_default();
        let capture_backend = raw_frame
            .as_ref()
            .map(|f| f.backend.to_string())
            .unwrap_or_else(|| self.capture.backend_name().to_string());

        // Auto-OCR fallback: if UIA returned sparse (< 3 actionable refs) or timed out, run fast WinRT OCR!
        let actionable_count = ax_snapshot
            .as_ref()
            .map(|s| s.nodes.iter().filter(|n| n.ref_id.is_some()).count())
            .unwrap_or(0);
        let trigger_auto_ocr = opts.auto_ocr_fallback
            && !opts.include_ocr
            && (diagnostics.uia_timed_out
                || diagnostics.target_window_hung
                || (opts.include_uia && actionable_count < 3));

        let already_cropped_for_ocr = prefetched_is_ocr_crop || dxgi_direct_ocr_roi.is_some();
        let ocr = if let Some((pre_ocr, pre_ocr_us)) = prefetched_ocr {
            timing.ocr_us = pre_ocr_us;
            Some(pre_ocr)
        } else if (opts.include_ocr || trigger_auto_ocr) && raw_frame.is_some() {
            let t0 = Instant::now();
            let frame_ref = raw_frame.as_ref().unwrap();
            let cropped_holder = if already_cropped_for_ocr {
                None
            } else {
                eff_ocr_crop.and_then(|rel| {
                    let abs_crop = Rect::new(
                        frame_ref.rect.x + rel.x.max(0),
                        frame_ref.rect.y + rel.y.max(0),
                        rel.width,
                        rel.height,
                    );
                    frame_ref.crop(abs_crop)
                })
            };
            let ocr_target_frame = cropped_holder.as_ref().unwrap_or(frame_ref);
            let prev_cache = self.last_ocr_cache.lock().get(&target_hwnd).cloned();
            match recognize_frame_incremental(ocr_target_frame, prev_cache.as_ref()) {
                Ok((res, new_cache)) => {
                    self.last_ocr_cache.lock().insert(target_hwnd, new_cache);
                    timing.ocr_us = elapsed_us(t0);
                    if trigger_auto_ocr {
                        diagnostics.auto_ocr_triggered = true;
                    }
                    Some(res)
                }
                Err(e) => {
                    timing.ocr_us = elapsed_us(t0);
                    if opts.include_ocr {
                        diagnostics.warnings.push(format!("OCR failed: {e}"));
                    }
                    None
                }
            }
        } else {
            None
        };

        let ocr_diff_text = if let Some(ref o) = ocr {
            let cur_lines: Vec<String> = o.lines.iter().map(|l| l.text.clone()).collect();
            let mut ocr_map = self.last_ocr_lines.lock();
            let diff_opt = if opts.ocr_diff {
                let prev = ocr_map.get(&target_hwnd).map(|v| v.as_slice()).unwrap_or(&[]);
                Some(format_ocr_diff(prev, &cur_lines))
            } else {
                None
            };
            ocr_map.insert(target_hwnd, cur_lines);
            diff_opt
        } else {
            None
        };

        // Format AX tree (compact / diff / json) and persist last snapshot for future diffs.
        let mut ax_compact = None;
        let mut ax_tree_out = None;
        let mut ax_generation = None;
        if let Some(snap) = ax_snapshot.as_ref() {
            ax_generation = Some(snap.generation);
            let sig = ax_tree_signature(snap);
            self.last_ax_sig.store(sig, Ordering::Relaxed);

            let mut prev_guard = self.last_ax.lock();
            match opts.ax_format {
                AxFormat::Compact => {
                    ax_compact = Some(format_ax_compact(snap));
                }
                AxFormat::Diff => {
                    ax_compact = Some(match prev_guard.as_ref() {
                        Some(prev) => format_ax_diff(prev, snap),
                        None => format_ax_compact(snap),
                    });
                }
                AxFormat::Digest => {
                    ax_compact = Some(format_eval_digest(prev_guard.as_ref(), snap));
                }
                AxFormat::Json => {
                    ax_tree_out = Some(snap.clone());
                }
            }
            *prev_guard = Some(snap.clone());
        }

        // Optional dirty-region cropping, SoM / Grid overlays, and fast BGRA->JPEG/PNG encoding.
        let should_encode = opts.include_image && (!opts.only_if_changed || frame_changed);
        let encoded_image = if should_encode {
            if let Some(mut frame) = raw_frame.take() {
                if opts.crop_to_dirty && !frame.dirty_rects.is_empty() {
                    let mut union = Rect::default();
                    for dr in &frame.dirty_rects {
                        union = union.union(*dr);
                    }
                    let padded = union.pad(24);
                    if let Some(cropped) = frame.crop(padded) {
                        frame = cropped;
                    }
                }

                // Draw overlays directly on BGRA pixels before encoding (~0.1-0.4ms).
                let t_ov = Instant::now();
                match opts.overlay {
                    OverlayMode::None => {}
                    OverlayMode::Som => {
                        if let Some(snap) = ax_snapshot.as_ref() {
                            draw_som_overlay(
                                &mut frame.bgra,
                                frame.width,
                                frame.height,
                                frame.rect,
                                &snap.nodes,
                            );
                        }
                    }
                    OverlayMode::Grid => {
                        draw_grid_overlay(&mut frame.bgra, frame.width, frame.height, frame.rect);
                    }
                    OverlayMode::Both => {
                        draw_grid_overlay(&mut frame.bgra, frame.width, frame.height, frame.rect);
                        if let Some(snap) = ax_snapshot.as_ref() {
                            draw_som_overlay(
                                &mut frame.bgra,
                                frame.width,
                                frame.height,
                                frame.rect,
                                &snap.nodes,
                            );
                        }
                    }
                }
                timing.overlay_us = elapsed_us(t_ov);

                let t_enc = Instant::now();
                match encode_frame(&frame, opts.image_format, opts.jpeg_quality, opts.max_width) {
                    Ok(img) => {
                        timing.encode_us = elapsed_us(t_enc);
                        Some(img)
                    }
                    Err(e) => {
                        timing.encode_us = elapsed_us(t_enc);
                        diagnostics.warnings.push(format!("Image encode error: {e}"));
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let events = if opts.include_events {
            self.filter_events_if_restricted(self.events.drain_recent(40))
        } else {
            Vec::new()
        };
        let cursor = get_cursor_state();
        if let Some(clip) = cursor.clip_rect {
            diagnostics.warnings.push(format!(
                "OS cursor is currently confined by ClipCursor to ({},{} {}x{})",
                clip.x, clip.y, clip.width, clip.height
            ));
        }
        if cursor.in_movesize {
            diagnostics.warnings.push(
                "Foreground thread is inside a modal window move/resize loop (GUI_INMOVESIZE)".into(),
            );
        }
        let (monitors, windows) = if opts.include_windows {
            (Some(list_monitors()), Some(self.list_windows()))
        } else {
            (None, None)
        };

        let mut uia_values: Vec<UiaNodeValue> = Vec::new();
        for raw_q in &opts.uia_read_values {
            let q = raw_q.trim();
            if q.is_empty() {
                continue;
            }
            let res = if prefetched_uia_value
                .as_ref()
                .map(|(pq, _)| pq == q)
                .unwrap_or(false)
            {
                Ok(prefetched_uia_value.take().unwrap().1)
            } else if q.starts_with("@e") {
                match self.resolve_ref_hwnd(q) {
                    Ok(rh) => {
                        if let Err(e) = self.enforce_observe_authorized(&opts.target, rh, "read_uia_value") {
                            Err(e)
                        } else {
                            self.uia.read_value(Some(q.to_string()), target_hwnd, None, 400)
                        }
                    }
                    Err(e) => Err(e),
                }
            } else {
                self.uia.read_value(None, target_hwnd, Some(q.to_string()), 400)
            };
            match res {
                Ok(mut v) => {
                    let cur_lines = split_uia_value_lines(&v.value);
                    let prev_lines = self
                        .last_uia_value_lines
                        .lock()
                        .insert((target_hwnd, v.name.clone()), cur_lines.clone());
                    if opts.uia_read_value_diff {
                        if let Some(prev) = prev_lines {
                            v.value = extract_exact_text_diff_lines(&prev, &cur_lines).join("\n");
                        }
                    }
                    uia_values.push(v);
                }
                Err(e) => diagnostics.warnings.push(format!("uia_read_value({q}): {e}")),
            }
        }

        let visual_controls = if opts.detect_visual_controls {
            if let Some(frame_ref) = raw_frame.as_ref() {
                let mut exclude_rects: Vec<Rect> = Vec::new();
                if let Some(o) = ocr.as_ref() {
                    for line in &o.lines {
                        exclude_rects.push(line.rect);
                    }
                }
                if let Some(snap) = ax_snapshot.as_ref() {
                    for node in &snap.nodes {
                        if node.ref_id.is_some() && !node.rect.is_empty() {
                            exclude_rects.push(node.rect);
                        }
                    }
                }
                let detected = crate::introspect::visual_controls::detect_visual_controls(
                    frame_ref,
                    &exclude_rects,
                );
                let mut map = self.last_visual_controls.lock();
                map.clear();
                for vc in &detected {
                    map.insert(vc.ref_id.clone(), (target_hwnd, vc.center));
                }
                detected
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        timing.total_us = elapsed_us(total_start);

        Ok(ObserveResult {
            timestamp_ms: now_unix_ms(),
            frame_seq,
            frame_changed,
            capture_backend,
            capture_rect,
            dirty_rects,
            cursor,
            active_window,
            monitors,
            windows,
            ax_generation,
            introspect_backend,
            ax_compact,
            ax_tree: ax_tree_out,
            ocr,
            ocr_diff_text,
            uia_values,
            visual_controls,
            events,
            image: encoded_image,
            diagnostics,
            timing,
        })
    }

    /// Event-driven smart settlement:
    /// 1) Waits for the first DXGI dirty-rect or WinEvent reaction up to `first_change_timeout_ms`.
    /// 2) Once change is seen, waits until compositor stays quiet for `quiet_ms` (capped by `max_wait_ms`).
    /// Zero full-frame CPU readbacks during settlement!
    pub fn wait_until_settled(
        &self,
        region: Option<Rect>,
        pre_event_seq: u64,
        opts: &SettleOptions,
    ) -> (bool, bool, Option<u64>, u64) {
        self.wait_until_settled_for_pid(region, None, pre_event_seq, opts)
    }

    pub fn wait_until_settled_for_pid(
        &self,
        region: Option<Rect>,
        target_pid: Option<u32>,
        pre_event_seq: u64,
        opts: &SettleOptions,
    ) -> (bool, bool, Option<u64>, u64) {
        if !opts.enabled {
            return (true, false, None, 0);
        }
        let start = Instant::now();
        let first_change_deadline =
            start + Duration::from_millis(opts.first_change_timeout_ms.clamp(10, 5000));
        let hard_deadline = start + Duration::from_millis(opts.max_wait_ms.clamp(20, 10_000));
        let quiet_dur = Duration::from_millis(opts.quiet_ms.clamp(5, 1000));

        let mut observed_change = false;
        let mut first_change_us: Option<u64> = None;
        let mut last_activity = start;
        let mut last_ev_seq = pre_event_seq;

        loop {
            let now = Instant::now();
            if now >= hard_deadline {
                return (false, observed_change, first_change_us, elapsed_us(start));
            }
            if !observed_change && now >= first_change_deadline {
                return (true, false, None, elapsed_us(start));
            }
            if observed_change && now.duration_since(last_activity) >= quiet_dur {
                return (true, true, first_change_us, elapsed_us(start));
            }

            let rem_ms = if observed_change {
                quiet_dur
                    .saturating_sub(now.duration_since(last_activity))
                    .min(hard_deadline.saturating_duration_since(now))
                    .as_millis()
                    .clamp(1, 12) as u32
            } else {
                first_change_deadline
                    .saturating_duration_since(now)
                    .min(hard_deadline.saturating_duration_since(now))
                    .as_millis()
                    .clamp(1, 12) as u32
            };

            let poll = self.capture.poll_change(region, rem_ms);
            let (event_fired, cur_ev_seq) =
                self.events.has_event_since_for_pid(last_ev_seq, target_pid);
            last_ev_seq = cur_ev_seq;

            if poll.changed || event_fired {
                if !observed_change {
                    observed_change = true;
                    first_change_us = Some(elapsed_us(start));
                }
                last_activity = Instant::now();
            }
        }
    }

    /// ROI pixel-hash verified DXGI settlement:
    /// Eliminates SwapChain full-window present false churn (e.g. 1Hz status clocks or blinking
    /// carets outside `roi` causing DWM dirty rects to overlap `roi`) using zero-allocation
    /// in-place DXGI staging ROI hashing (~0.4-0.8ms). Materializes the final settled ROI frame
    /// once at exit when `prefetch_roi_frame` is true so `observe_inner` skips a duplicate capture.
    fn wait_until_settled_dxgi_roi(
        &self,
        roi: Rect,
        target_pid: Option<u32>,
        pre_event_seq: u64,
        pre_roi_hash: u64,
        ignore_nonvisual_events: bool,
        prefetch_roi_frame: bool,
        opts: &SettleOptions,
    ) -> (bool, bool, Option<u64>, u64, Option<(RawFrame, u64)>) {
        if !opts.enabled {
            return (true, false, None, 0, None);
        }
        let start = Instant::now();
        let first_change_deadline =
            start + Duration::from_millis(opts.first_change_timeout_ms.clamp(10, 5000));
        let hard_deadline = start + Duration::from_millis(opts.max_wait_ms.clamp(20, 10_000));
        let quiet_dur = Duration::from_millis(opts.quiet_ms.clamp(5, 1000));

        let mut observed_change = false;
        let mut first_change_us: Option<u64> = None;
        let mut last_activity = start;
        let mut last_ev_seq = pre_event_seq;
        let mut last_roi_hash = pre_roi_hash;

        let materialize_final = || -> Option<(RawFrame, u64)> {
            if !prefetch_roi_frame {
                return None;
            }
            let t_cap = Instant::now();
            self.capture
                .capture_rect(roi)
                .ok()
                .map(|f| (f, elapsed_us(t_cap)))
        };

        loop {
            let now = Instant::now();
            if now >= hard_deadline {
                return (
                    false,
                    observed_change,
                    first_change_us,
                    elapsed_us(start),
                    materialize_final(),
                );
            }
            if !observed_change && now >= first_change_deadline {
                return (true, false, None, elapsed_us(start), materialize_final());
            }
            if observed_change && now.duration_since(last_activity) >= quiet_dur {
                return (
                    true,
                    true,
                    first_change_us,
                    elapsed_us(start),
                    materialize_final(),
                );
            }

            let rem_ms = if observed_change {
                quiet_dur
                    .saturating_sub(now.duration_since(last_activity))
                    .min(hard_deadline.saturating_duration_since(now))
                    .as_millis()
                    .clamp(1, 12) as u32
            } else {
                first_change_deadline
                    .saturating_duration_since(now)
                    .min(hard_deadline.saturating_duration_since(now))
                    .as_millis()
                    .clamp(1, 12) as u32
            };

            let poll_t0 = Instant::now();
            let poll = self.capture.poll_change(Some(roi), rem_ms);
            let (event_fired, cur_ev_seq) =
                self.events.has_event_since_for_pid(last_ev_seq, target_pid);
            last_ev_seq = cur_ev_seq;

            let mut real_activity = false;
            if poll.changed {
                if let Some(h) = self.capture.poll_dxgi_roi_hash(roi) {
                    if last_roi_hash == 0 || h != last_roi_hash {
                        last_roi_hash = h;
                        real_activity = true;
                    }
                } else {
                    real_activity = true;
                }
            }
            if !real_activity && event_fired && !ignore_nonvisual_events {
                real_activity = true;
            }

            if real_activity {
                if !observed_change {
                    observed_change = true;
                    first_change_us = Some(elapsed_us(start));
                }
                last_activity = Instant::now();
            } else {
                // Prevent busy-spin when outside-ROI desktop frames or SwapChain full-window
                // presents with identical ROI pixels cause `poll_change` to return immediately.
                let min_pace = Duration::from_millis(rem_ms.min(8) as u64);
                let spent = poll_t0.elapsed();
                if spent < min_pace {
                    let rem_hard = hard_deadline.saturating_duration_since(Instant::now());
                    if !rem_hard.is_zero() {
                        precise_sleep((min_pace - spent).min(rem_hard));
                    }
                }
            }
        }
    }

    /// Evaluates a local high-frequency wait predicate in Rust (zero LLM round-trips).
    pub fn wait_for(&self, cond: &WaitCondition) -> Result<WaitResult> {
        let start = Instant::now();
        match cond {
            WaitCondition::VisualChange { region, timeout_ms } => {
                let deadline = start + Duration::from_millis((*timeout_ms).clamp(10, 30_000));
                while Instant::now() < deadline {
                    let rem = deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .clamp(1, 16) as u32;
                    let poll = self.capture.poll_change(*region, rem);
                    if poll.changed {
                        let matched_rect = poll.dirty_rects.first().copied();
                        return Ok(WaitResult {
                            satisfied: true,
                            elapsed_us: elapsed_us(start),
                            details: format!(
                                "Visual change detected via {} ({} dirty rects)",
                                poll.backend,
                                poll.dirty_rects.len()
                            ),
                            matched_rect,
                            matched_ref: None,
                        });
                    }
                }
                Ok(WaitResult {
                    satisfied: false,
                    elapsed_us: elapsed_us(start),
                    details: format!("Timed out after {}ms waiting for visual change", timeout_ms),
                    matched_rect: None,
                    matched_ref: None,
                })
            }
            WaitCondition::VisualSettle {
                region,
                quiet_ms,
                timeout_ms,
            } => {
                let deadline = start + Duration::from_millis((*timeout_ms).clamp(10, 30_000));
                let quiet = Duration::from_millis((*quiet_ms).clamp(10, 5000));
                let mut last_change = start;
                while Instant::now() < deadline {
                    if last_change.elapsed() >= quiet {
                        return Ok(WaitResult {
                            satisfied: true,
                            elapsed_us: elapsed_us(start),
                            details: format!("Visual frame settled for {}ms", quiet_ms),
                            matched_rect: *region,
                            matched_ref: None,
                        });
                    }
                    let poll = self.capture.poll_change(*region, 10);
                    if poll.changed {
                        last_change = Instant::now();
                    }
                }
                Ok(WaitResult {
                    satisfied: false,
                    elapsed_us: elapsed_us(start),
                    details: format!("Timed out after {}ms waiting for visual settle", timeout_ms),
                    matched_rect: None,
                    matched_ref: None,
                })
            }
            WaitCondition::UiaElement {
                name_contains,
                automation_id,
                control_type,
                disappear,
                timeout_ms,
            } => {
                let deadline = start + Duration::from_millis((*timeout_ms).clamp(10, 30_000));
                while Instant::now() < deadline {
                    let fg_hwnd = get_foreground_window().map(|w| w.hwnd).unwrap_or(0);
                    let found = self
                        .uia
                        .find_element(
                            fg_hwnd,
                            name_contains.clone(),
                            automation_id.clone(),
                            control_type.clone(),
                            400,
                        )
                        .ok()
                        .flatten();
                    if *disappear && found.is_none() {
                        return Ok(WaitResult {
                            satisfied: true,
                            elapsed_us: elapsed_us(start),
                            details: "Matching UIA element disappeared".into(),
                            matched_rect: None,
                            matched_ref: None,
                        });
                    }
                    if !*disappear {
                        if let Some(node) = found {
                            return Ok(WaitResult {
                                satisfied: true,
                                elapsed_us: elapsed_us(start),
                                details: format!(
                                    "Found {} \"{}\" ({:?})",
                                    node.control_type, node.name, node.ref_id
                                ),
                                matched_rect: Some(node.rect),
                                matched_ref: node.ref_id,
                            });
                        }
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Ok(WaitResult {
                    satisfied: false,
                    elapsed_us: elapsed_us(start),
                    details: format!("Timed out after {}ms waiting for UIA element", timeout_ms),
                    matched_rect: None,
                    matched_ref: None,
                })
            }
            WaitCondition::Window {
                title_contains,
                process_name,
                foreground,
                timeout_ms,
            } => {
                let deadline = start + Duration::from_millis((*timeout_ms).clamp(10, 30_000));
                let tq = title_contains.as_ref().map(|s| s.to_ascii_lowercase());
                let pq = process_name.as_ref().map(|s| s.to_ascii_lowercase());
                while Instant::now() < deadline {
                    let candidates = if *foreground {
                        get_foreground_window().into_iter().collect()
                    } else {
                        list_windows()
                    };
                    if let Some(win) = candidates.into_iter().find(|w| {
                        let t_ok = tq
                            .as_ref()
                            .map(|q| w.title.to_ascii_lowercase().contains(q))
                            .unwrap_or(true);
                        let p_ok = pq
                            .as_ref()
                            .map(|q| w.process_name.to_ascii_lowercase().contains(q))
                            .unwrap_or(true);
                        t_ok && p_ok
                    }) {
                        return Ok(WaitResult {
                            satisfied: true,
                            elapsed_us: elapsed_us(start),
                            details: format!(
                                "Matched window 0x{:X} \"{}\" ({})",
                                win.hwnd, win.title, win.process_name
                            ),
                            matched_rect: Some(win.rect),
                            matched_ref: None,
                        });
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Ok(WaitResult {
                    satisfied: false,
                    elapsed_us: elapsed_us(start),
                    details: format!("Timed out after {}ms waiting for window", timeout_ms),
                    matched_rect: None,
                    matched_ref: None,
                })
            }
            WaitCondition::OcrText {
                text_contains,
                region,
                timeout_ms,
            } => {
                let deadline = start + Duration::from_millis((*timeout_ms).clamp(20, 30_000));
                let target = match region {
                    Some(r) => ObserveTarget::Rect { rect: *r },
                    None => ObserveTarget::Foreground,
                };
                while Instant::now() < deadline {
                    if let Ok(ocr) = self.ocr_target(&target, false) {
                        if let Some(rect) = find_ocr_text_rect(&ocr, text_contains) {
                            return Ok(WaitResult {
                                satisfied: true,
                                elapsed_us: elapsed_us(start),
                                details: format!("OCR matched \"{}\"", text_contains),
                                matched_rect: Some(rect),
                                matched_ref: None,
                            });
                        }
                    }
                    thread::sleep(Duration::from_millis(35));
                }
                Ok(WaitResult {
                    satisfied: false,
                    elapsed_us: elapsed_us(start),
                    details: format!("Timed out after {}ms waiting for OCR text \"{}\"", timeout_ms, text_contains),
                    matched_rect: None,
                    matched_ref: None,
                })
            }
            WaitCondition::WindowResponsive { hwnd, timeout_ms } => {
                let deadline = start + Duration::from_millis((*timeout_ms).clamp(10, 30_000));
                while Instant::now() < deadline {
                    if crate::introspect::windows::is_window_responsive(*hwnd, 25) {
                        return Ok(WaitResult {
                            satisfied: true,
                            elapsed_us: elapsed_us(start),
                            details: format!("Window 0x{:X} responded to WM_NULL", hwnd),
                            matched_rect: None,
                            matched_ref: None,
                        });
                    }
                    precise_sleep(Duration::from_millis(3));
                }
                Ok(WaitResult {
                    satisfied: false,
                    elapsed_us: elapsed_us(start),
                    details: format!("Window 0x{:X} stayed unresponsive for {}ms", hwnd, timeout_ms),
                    matched_rect: None,
                    matched_ref: None,
                })
            }
            WaitCondition::PixelColor {
                x,
                y,
                r,
                g,
                b,
                tolerance,
                timeout_ms,
            } => {
                let deadline = start + Duration::from_millis((*timeout_ms).clamp(10, 30_000));
                let tol = *tolerance as i16;
                while Instant::now() < deadline {
                    if let Ok(p) = self.probe_pixel(*x, *y) {
                        let dr = (p.r as i16 - *r as i16).abs();
                        let dg = (p.g as i16 - *g as i16).abs();
                        let db = (p.b as i16 - *b as i16).abs();
                        if dr <= tol && dg <= tol && db <= tol {
                            return Ok(WaitResult {
                                satisfied: true,
                                elapsed_us: elapsed_us(start),
                                details: format!(
                                    "Pixel ({},{}) matched {} (target #{:02X}{:02X}{:02X})",
                                    x, y, p.hex, r, g, b
                                ),
                                matched_rect: Some(Rect::new(*x, *y, 1, 1)),
                                matched_ref: None,
                            });
                        }
                    }
                    let _ = self
                        .capture
                        .poll_change(Some(Rect::new(*x, *y, 1, 1)), 8);
                }
                Ok(WaitResult {
                    satisfied: false,
                    elapsed_us: elapsed_us(start),
                    details: format!("Timed out after {}ms waiting for pixel ({},{})", timeout_ms, x, y),
                    matched_rect: None,
                    matched_ref: None,
                })
            }
        }
    }

    /// Checks whether point `pt` belonging to `expected_root_hwnd` is currently occluded by
    /// another window. If `auto_unocclude` is enabled and `expected_root_hwnd` is authorized,
    /// brings `expected_root_hwnd` cleanly to the front without clicking through any occluder!
    fn maybe_unocclude_point(&self, expected_root_hwnd: u64, pt: Point) -> Result<Option<String>> {
        if expected_root_hwnd == 0 {
            return Ok(None);
        }
        let Some((top_hwnd, top_pid)) = crate::introspect::windows::fast_top_window_hwnd_pid_at_point(pt) else {
            return Ok(None);
        };
        if top_hwnd == expected_root_hwnd {
            return Ok(None);
        }
        // Never unocclude a parent window over its own active popup menu, dropdown, or owned modal dialog!
        if let Some(top_auth) = crate::introspect::windows::auth_info_for_hwnd(top_hwnd) {
            if top_auth.root_owner_hwnd == expected_root_hwnd
                || (top_auth.is_transient_popup
                    && crate::introspect::windows::auth_info_for_hwnd(expected_root_hwnd)
                        .map(|e| e.pid == top_pid)
                        .unwrap_or(false))
            {
                return Ok(None);
            }
        }
        let cfg = self.input.get_guardrails();
        if cfg.auto_unocclude {
            // Only unocclude if expected_root_hwnd is authorized; NEVER steal focus from or click an unauthorized window!
            if self.input.enforce_window_authorized(expected_root_hwnd, "auto_unocclude").is_ok() {
                // Never call focus_window_hwnd / SetForegroundWindow on a transient popup (`ComboLBox`,
                // `#32768`, tooltip): activating a popup breaks Win32 capture and can dismiss it or strip
                // topmost Z-order. Lift it above topmost parents with SWP_NOACTIVATE instead!
                if crate::introspect::windows::is_transient_popup_window_hwnd(expected_root_hwnd) {
                    crate::introspect::windows::raise_popup_noactivate(expected_root_hwnd);
                } else {
                    let _ = focus_window_hwnd(expected_root_hwnd);
                }
                precise_sleep(Duration::from_millis(4));
                if let Some((now_top, _)) = crate::introspect::windows::fast_top_window_hwnd_pid_at_point(pt) {
                    if now_top == expected_root_hwnd {
                        return Ok(Some(format!(
                            "Auto-unoccluded window 0x{:X} (was behind 0x{:X})",
                            expected_root_hwnd, top_hwnd
                        )));
                    }
                }
            }
        }
        let top_h = windows::Win32::Foundation::HWND(top_hwnd as *mut std::ffi::c_void);
        let top_title = crate::introspect::windows::get_window_title(top_h);
        let exp_h = windows::Win32::Foundation::HWND(expected_root_hwnd as *mut std::ffi::c_void);
        let exp_cls = crate::introspect::windows::get_window_class(exp_h);
        Ok(Some(format!(
            "Warning: target point ({},{}) on 0x{:X} [{}] is occluded by window 0x{:X} \"{}\"",
            pt.x, pt.y, expected_root_hwnd, exp_cls, top_hwnd, top_title
        )))
    }

    fn resolve_action_target(
        &self,
        target: &ActionTarget,
    ) -> Result<(Point, Option<String>)> {
        self.resolve_action_target_ex(target, true)
    }

    fn resolve_action_target_ex(
        &self,
        target: &ActionTarget,
        allow_unocclude: bool,
    ) -> Result<(Point, Option<String>)> {
        match target {
            ActionTarget::Point { x, y } => Ok((Point::new(*x, *y), None)),
            ActionTarget::WindowRelative { hwnd, rx, ry } => {
                let pt = crate::introspect::windows::client_point_to_screen(*hwnd, *rx, *ry)?;
                let note = if allow_unocclude {
                    let root = crate::introspect::windows::window_root_identity(*hwnd)
                        .map(|(r, _, _)| r)
                        .unwrap_or(*hwnd);
                    self.maybe_unocclude_point(root, pt)?
                } else {
                    None
                };
                Ok((pt, note))
            }
            ActionTarget::Selector { selector } => {
                let node = self
                    .find_element_by_selector(selector)?
                    .ok_or_else(|| anyhow!("No live element matched selector {:?}", selector))?;
                let mut warnings = Vec::new();
                if !node.is_enabled {
                    warnings.push(format!("Warning: selected {} \"{}\" is DISABLED", node.control_type, node.name));
                }
                let center = node.rect.center();
                let root = if node.hwnd != 0 {
                    crate::introspect::windows::window_root_identity(node.hwnd)
                        .map(|(r, _, _)| r)
                        .unwrap_or(node.hwnd)
                } else {
                    selector.hwnd.unwrap_or(0)
                };
                if root != 0 && !crate::introspect::windows::is_window_responsive(root, 20) {
                    warnings.push(format!(
                        "Warning: target window 0x{:X} UI message pump is BLOCKED/UNRESPONSIVE (check sibling processes for held locks)",
                        root
                    ));
                }
                if allow_unocclude {
                    if let Some(unocc) = self.maybe_unocclude_point(root, center)? {
                        warnings.push(unocc);
                    }
                }
                // Re-read live center if auto_unocclude shifted/restored the window!
                let final_pt = if allow_unocclude && node.hwnd != 0 {
                    node.ref_id
                        .as_deref()
                        .and_then(|rid| self.win32_fast.resolve_ref(rid))
                        .map(|r| r.center)
                        .unwrap_or(center)
                } else {
                    center
                };
                Ok((
                    final_pt,
                    if warnings.is_empty() {
                        None
                    } else {
                        Some(warnings.join("; "))
                    },
                ))
            }
            ActionTarget::Ref(ref_id) => {
                // Support clickable visual-control refs (`@vN`) from `observe --detect-icons`.
                if ref_id.starts_with("@v") {
                    let (hwnd, center) = self
                        .last_visual_controls
                        .lock()
                        .get(ref_id)
                        .copied()
                        .ok_or_else(|| {
                            anyhow!("Unknown or expired visual control ref '{ref_id}' (run observe --detect-icons)")
                        })?;
                    let note = if allow_unocclude && hwnd != 0 {
                        let root = crate::introspect::windows::window_root_identity(hwnd)
                            .map(|(r, _, _)| r)
                            .unwrap_or(hwnd);
                        self.maybe_unocclude_point(root, center)?
                    } else {
                        None
                    };
                    return Ok((center, note));
                }
                // Check `win32_fast`'s active generation first (~2us):
                // - If found and alive, use it.
                // - If found in the latest generation but its HWND closed (e.g. dismissed modal/popup),
                //   fail explicitly instead of mis-clicking an unrelated `@eN` from an older turn!
                // - If absent from `win32_fast`'s active generation, resolve via `uia` (`uia_island` or pure UIA).
                if let Some(fast_res) = self.win32_fast.resolve_ref_latest_checked(ref_id) {
                    let fast = fast_res?;
                    let mut warnings = Vec::new();
                    if !fast.is_enabled {
                        warnings.push(format!("Warning: target {} \"{}\" is DISABLED", fast.ref_id, fast.name));
                    }
                    if let Some((root_hwnd, _, _)) = crate::introspect::windows::window_root_identity(fast.hwnd) {
                        if !crate::introspect::windows::is_window_responsive(root_hwnd, 20) {
                            warnings.push(format!(
                                "Warning: target window 0x{:X} UI message pump is BLOCKED/UNRESPONSIVE (check sibling processes for held locks)",
                                root_hwnd
                            ));
                        }
                        if allow_unocclude {
                            if let Some(unocc) = self.maybe_unocclude_point(root_hwnd, fast.center)? {
                                warnings.push(unocc);
                            }
                        }
                    }
                    let note = if warnings.is_empty() {
                        None
                    } else {
                        Some(warnings.join("; "))
                    };
                    return Ok((fast.center, note));
                }

                if let Ok(resolved) = self.uia.resolve_ref(ref_id, 500) {
                    let mut warnings = Vec::new();
                    if !resolved.is_enabled {
                        warnings.push(format!("Warning: target {} \"{}\" is DISABLED", resolved.ref_id, resolved.name));
                    }
                    if resolved.is_offscreen {
                        let _ = self.uia.execute_pattern(
                            UiaPatternAction::ScrollIntoView {
                                ref_id: resolved.ref_id.clone(),
                            },
                            300,
                        );
                    }
                    if resolved.hwnd != 0 {
                        // Child UIA islands (such as embedded WebView2 Chrome_WidgetWin_0 or
                        // Ribbon NetUIHWND) must resolve to their top-level GA_ROOT HWND before
                        // checking pump responsiveness or calling SetForegroundWindow/auto_unocclude.
                        let root_hwnd = crate::introspect::windows::window_root_identity(resolved.hwnd)
                            .map(|(r, _, _)| r)
                            .unwrap_or(resolved.hwnd);
                        if !crate::introspect::windows::is_window_responsive(root_hwnd, 20) {
                            warnings.push(format!(
                                "Warning: target window 0x{:X} UI message pump is BLOCKED/UNRESPONSIVE (check sibling processes for held locks)",
                                root_hwnd
                            ));
                        }
                        if allow_unocclude {
                            if let Some(unocc) = self.maybe_unocclude_point(root_hwnd, resolved.center)? {
                                warnings.push(unocc);
                            }
                        }
                    }
                    let note = if warnings.is_empty() {
                        None
                    } else {
                        Some(warnings.join("; "))
                    };
                    return Ok((resolved.center, note));
                }

                Err(anyhow!(
                    "Unknown or expired element ref '{ref_id}' (run observe or observe_workspace to refresh)"
                ))
            }
        }
    }

    fn resolve_ref_hwnd(&self, ref_id: &str) -> Result<u64> {
        if let Some(fast_res) = self.win32_fast.resolve_ref_latest_checked(ref_id) {
            return Ok(fast_res?.hwnd);
        }
        // Sub-microsecond in-RAM lookup avoids 3 cross-process COM RPCs before every pattern call.
        if let Some(hwnd) = self.uia.lookup_ref_hwnd_cached(ref_id) {
            if hwnd != 0 {
                return Ok(hwnd);
            }
            return Ok(get_foreground_window().map(|w| w.hwnd).unwrap_or(0));
        }
        if let Ok(r) = self.uia.resolve_ref(ref_id, 500) {
            if r.hwnd != 0 {
                return Ok(r.hwnd);
            }
            return Ok(get_foreground_window().map(|w| w.hwnd).unwrap_or(0));
        }
        Err(anyhow!(
            "Unknown or expired element ref '{ref_id}' (run observe or observe_workspace to refresh)"
        ))
    }

    /// Executes a batch of actions sequentially without capturing a final screenshot.
    pub fn execute_actions(&self, actions: &[Action]) -> Vec<ActionOutcome> {
        self.execute_actions_with_target(actions, None)
    }

    /// Executes a batch of actions sequentially with an optional target HWND context
    /// (used for name-based UIA pattern resolution when a `@eN` ref is not supplied).
    pub fn execute_actions_with_target(
        &self,
        actions: &[Action],
        target_hwnd: Option<u64>,
    ) -> Vec<ActionOutcome> {
        let mut outcomes = Vec::with_capacity(actions.len());
        for (index, act) in actions.iter().enumerate() {
            let t0 = Instant::now();
            let outcome = self.execute_single_action(index, act, t0, target_hwnd);
            let ok = outcome.ok;
            outcomes.push(outcome);
            if !ok {
                // Stop executing remaining dependent actions in the pipeline if a step fails.
                break;
            }
        }
        outcomes
    }

    fn execute_single_action(
        &self,
        index: usize,
        act: &Action,
        t0: Instant,
        target_hwnd: Option<u64>,
    ) -> ActionOutcome {
        let finish = |name: &str,
                      res: Result<(Option<Point>, Option<String>)>|
         -> ActionOutcome {
            match res {
                Ok((pt, note)) => ActionOutcome {
                    index,
                    action: name.to_string(),
                    ok: true,
                    elapsed_us: elapsed_us(t0),
                    resolved_point: pt,
                    note,
                },
                Err(e) => ActionOutcome {
                    index,
                    action: name.to_string(),
                    ok: false,
                    elapsed_us: elapsed_us(t0),
                    resolved_point: None,
                    note: Some(e.to_string()),
                },
            }
        };

        match act {
            Action::Move {
                target,
                duration_ms,
            } => finish("move", (|| {
                let (pt, warn) = self.resolve_action_target(target)?;
                let n = self.input.move_mouse(pt, *duration_ms)?;
                Ok((Some(pt), merge_notes(warn, n)))
            })()),
            Action::Hover { target, dwell_ms } => finish("hover", (|| {
                let (pt, warn) = self.resolve_action_target(target)?;
                let n1 = self.input.move_mouse(pt, 18)?;
                // Gentle 1px micro-motion triggers Win32 TrackMouseEvent(TME_HOVER) & native tooltips reliably.
                precise_sleep(Duration::from_millis(8));
                let _ = self.input.move_mouse(Point::new(pt.x + 1, pt.y), 0)?;
                let _ = self.input.move_mouse(pt, 0)?;
                if *dwell_ms > 0 {
                    precise_sleep(Duration::from_millis((*dwell_ms).min(3000)));
                }
                Ok((Some(pt), merge_notes(warn, n1)))
            })()),
            Action::Click {
                target,
                button,
                clicks,
                duration_ms,
            } => finish("click", (|| {
                let (pt, warn) = self.resolve_action_target(target)?;
                let n = self.input.click(pt, *button, *clicks, *duration_ms)?;
                Ok((Some(pt), merge_notes(warn, n)))
            })()),
            Action::MouseDown { target, button } => finish("mouse_down", (|| {
                let (pt, warn) = match target {
                    Some(t) => {
                        let (p, w) = self.resolve_action_target(t)?;
                        (Some(p), w)
                    }
                    None => (None, None),
                };
                let n = self.input.mouse_down(pt, *button)?;
                Ok((pt, merge_notes(warn, n)))
            })()),
            Action::MouseUp { target, button } => finish("mouse_up", (|| {
                let (pt, warn) = match target {
                    Some(t) => {
                        let (p, w) = self.resolve_action_target_ex(t, false)?;
                        (Some(p), w)
                    }
                    None => (None, None),
                };
                let n = self.input.mouse_up(pt, *button)?;
                Ok((pt, merge_notes(warn, n)))
            })()),
            Action::Drag {
                from,
                to,
                button,
                duration_ms,
                steps,
            } => finish("drag", (|| {
                let (p0, w0) = self.resolve_action_target(from)?;
                let (p1, w1) = self.resolve_action_target_ex(to, false)?;
                let n = self.input.drag(p0, p1, *button, *duration_ms, *steps)?;
                Ok((Some(p1), merge_notes(merge_notes(w0, w1), n)))
            })()),
            Action::StagedDrag {
                from,
                hover_waypoint,
                to,
                button,
                hover_dwell_ms,
                duration_ms,
                steps,
            } => finish("staged_drag", (|| {
                let (p0, w0) = self.resolve_action_target(from)?;
                let (p_mid, w_mid) = self.resolve_action_target_ex(hover_waypoint, false)?;
                let leg_ms = (*duration_ms / 2).max(14);
                let _ = steps;

                let run_staged: Result<(Point, Option<String>)> = (|| {
                    let _ = self.input.mouse_down(Some(p0), *button)?;
                    precise_sleep(Duration::from_millis(4));
                    let _ = self.input.move_mouse(p_mid, leg_ms)?;
                    if *hover_dwell_ms > 0 {
                        precise_sleep(Duration::from_millis((*hover_dwell_ms).min(2000)));
                    }
                    // Resolve `to` LIVE while the button is held down (discovers dynamic 5-zone docking compasses!).
                    // Never call focus_window_hwnd/auto_unocclude mid-drag or SetCapture gets cancelled!
                    let (p_end, w_end) = self.resolve_action_target_ex(to, false)?;
                    let _ = self.input.move_mouse(p_end, leg_ms)?;
                    precise_sleep(Duration::from_millis(4));
                    let n_up = self.input.mouse_up(Some(p_end), *button)?;
                    precise_sleep(Duration::from_millis(6));
                    Ok((p_end, merge_notes(w_end, n_up)))
                })();

                match run_staged {
                    Ok((p_end, w_end)) => Ok((Some(p_end), merge_notes(merge_notes(w0, w_mid), w_end))),
                    Err(e) => {
                        self.input.release_all_held_inputs();
                        Err(e)
                    }
                }
            })()),
            Action::Scroll {
                target,
                delta_x,
                delta_y,
            } => finish("scroll", (|| {
                let (pt, warn) = match target {
                    Some(t) => {
                        let (p, w) = self.resolve_action_target(t)?;
                        (Some(p), w)
                    }
                    None => (None, None),
                };
                let n = self.input.scroll(pt, *delta_x, *delta_y)?;
                Ok((pt, merge_notes(warn, n)))
            })()),
            Action::ScrollUntilVisible {
                selector,
                scroll_target,
                delta_y,
                max_scrolls,
                settle_ms,
                click_when_visible,
            } => finish("scroll_until_visible", (|| {
                let mut probe_sel = selector.clone();
                probe_sel.wait_ready_ms = 0;

                // Fast check if target is already visible & comfortably inside viewport.
                if let Some(node) = self.find_element_by_selector(&probe_sel)? {
                    if node.rect.height >= 24 {
                        let pt = node.rect.center();
                        let cn = if *click_when_visible {
                            self.input.click(pt, crate::types::MouseButton::Left, 1, 0)?
                        } else {
                            None
                        };
                        return Ok((
                            Some(pt),
                            merge_notes(Some(format!("Already visible at {:?}", node.rect)), cn),
                        ));
                    }
                }

                let (scroll_pt, scroll_warn) = match scroll_target {
                    Some(st) => {
                        let (p, w) = self.resolve_action_target(st)?;
                        (p, w)
                    }
                    None => {
                        let root_h = self.resolve_selector_root_hwnd(&probe_sel);
                        if root_h == 0 {
                            return Err(anyhow!(
                                "scroll_until_visible could not resolve target window for selector"
                            ));
                        }
                        let crect = crate::introspect::windows::get_window_client_rect_screen(
                            windows::Win32::Foundation::HWND(root_h as *mut std::ffi::c_void),
                        );
                        if crect.is_empty() {
                            return Err(anyhow!("Target window client rect is empty"));
                        }
                        (crect.center(), None)
                    }
                };

                let base_step = if *delta_y == 0 { -3 } else { *delta_y };
                let mut cur_delta = base_step;
                let cap = (*max_scrolls).clamp(1, 120);
                let flip_at = ((cap * 2) / 3).max(4);
                let mut flipped = false;
                let pause = Duration::from_millis((*settle_ms).clamp(2, 200));

                for i in 1..=(cap + flip_at) {
                    let _ = self.input.scroll(Some(scroll_pt), 0, cur_delta)?;
                    precise_sleep(pause);

                    if let Some(mut node) = self.find_element_by_selector(&probe_sel)? {
                        // If partially clipped near viewport edge, nudge one more scroll step so center is squarely visible.
                        if node.rect.height < 24 {
                            let _ = self.input.scroll(Some(scroll_pt), 0, cur_delta)?;
                            precise_sleep(pause);
                            if let Some(n2) = self.find_element_by_selector(&probe_sel)? {
                                node = n2;
                            }
                        }
                        let pt = node.rect.center();
                        let cn = if *click_when_visible {
                            self.input.click(pt, crate::types::MouseButton::Left, 1, 0)?
                        } else {
                            None
                        };
                        return Ok((
                            Some(pt),
                            merge_notes(
                                scroll_warn,
                                merge_notes(
                                    Some(format!(
                                        "Revealed \"{}\" at {:?} after {} scroll steps",
                                        node.name, node.rect, i
                                    )),
                                    cn,
                                ),
                            ),
                        ));
                    }

                    if !flipped && i >= flip_at {
                        flipped = true;
                        cur_delta = -base_step;
                    }
                }

                Err(anyhow!(
                    "scroll_until_visible did not reveal matching element within {} scroll steps",
                    cap + flip_at
                ))
            })()),
            Action::SetSlider {
                target,
                target_value,
                min_value,
                max_value,
                tolerance,
            } => finish("set_slider", (|| {
                let (slider_hwnd, slider_rect) = match target {
                    ActionTarget::Ref(ref_id) => {
                        if let Some(fast) = self.win32_fast.resolve_ref(ref_id) {
                            (fast.hwnd, fast.rect)
                        } else {
                            let r = self.uia.resolve_ref(ref_id, 500)?;
                            (r.hwnd, r.rect)
                        }
                    }
                    ActionTarget::Selector { selector } => {
                        let node = self
                            .find_element_by_selector(selector)?
                            .ok_or_else(|| anyhow!("No live Slider matched selector {:?}", selector))?;
                        (node.hwnd, node.rect)
                    }
                    _ => {
                        let (pt, _) = self.resolve_action_target(target)?;
                        let h = unsafe {
                            windows::Win32::UI::WindowsAndMessaging::WindowFromPoint(
                                windows::Win32::Foundation::POINT { x: pt.x, y: pt.y },
                            )
                        };
                        let rect = crate::introspect::windows::get_visible_window_rect(h);
                        (h.0 as u64, rect)
                    }
                };
                if slider_rect.is_empty() {
                    return Err(anyhow!("Slider bounding rectangle is empty"));
                }
                if slider_hwnd != 0 {
                    self.input.enforce_window_authorized(slider_hwnd, "set_slider")?;
                }

                let (init_pos, lo, hi) = query_trackbar_info(slider_hwnd)
                    .map(|(p, mn, mx)| {
                        (
                            p,
                            min_value.unwrap_or(mn),
                            max_value.unwrap_or(mx),
                        )
                    })
                    .unwrap_or((
                        min_value.unwrap_or(0),
                        min_value.unwrap_or(0),
                        max_value.unwrap_or(100),
                    ));
                let span = (hi - lo).max(1);
                let goal = (*target_value).clamp(lo, hi);
                let tol = (*tolerance).max(0);

                // Compute proportional horizontal track coordinates (accounting for Win32 thumb gutter).
                let pad = 13.min(slider_rect.width / 6).max(4);
                let track_w = (slider_rect.width - pad * 2).max(4) as f64;
                let x_for_val = |v: i32| -> i32 {
                    let frac = ((v - lo) as f64 / (span as f64)).clamp(0.0, 1.0);
                    slider_rect.x + pad + (frac * track_w).round() as i32
                };
                let cy = slider_rect.y + slider_rect.height / 2;
                let from_pt = Point::new(x_for_val(init_pos), cy);
                let goal_pt = Point::new(x_for_val(goal), cy);

                let _ = self.input.drag(
                    from_pt,
                    goal_pt,
                    crate::types::MouseButton::Left,
                    28,
                    8,
                )?;
                precise_sleep(Duration::from_millis(3));

                // Closed-loop hardware arrow-key fine-tuning if thumb quantized off by a few units!
                let mut final_pos = goal;
                if slider_hwnd != 0 {
                    for _ in 0..24 {
                        let Some((cur, _, _)) = query_trackbar_info(slider_hwnd) else {
                            break;
                        };
                        final_pos = cur;
                        let diff = goal - cur;
                        if diff.abs() <= tol {
                            break;
                        }
                        let key = if diff > 0 { "Right" } else { "Left" };
                        let burst = (diff.unsigned_abs()).clamp(1, 12);
                        let _ = self.input.press_key_chord(key, burst)?;
                        precise_sleep(Duration::from_millis(2));
                    }
                    if let Some((cur, _, _)) = query_trackbar_info(slider_hwnd) {
                        final_pos = cur;
                    }
                    if (final_pos - goal).abs() > tol {
                        return Err(anyhow!(
                            "Slider reached {} instead of target {} (+/-{})",
                            final_pos,
                            goal,
                            tol
                        ));
                    }
                }

                Ok((
                    Some(goal_pt),
                    Some(format!(
                        "Slider set to {} (target {}, range {}..={})",
                        final_pos, goal, lo, hi
                    )),
                ))
            })()),
            Action::TypeText {
                text,
                target,
                clear_first,
                delay_ms,
            } => finish("type_text", (|| {
                let mut note = None;
                let mut pt_out = None;
                if let Some(t) = target {
                    let (pt, warn) = self.resolve_action_target(t)?;
                    pt_out = Some(pt);
                    let cn = self.input.click(pt, crate::types::MouseButton::Left, 1, 0)?;
                    note = merge_notes(warn, cn);
                    // Allow cross-process WM_MOUSEACTIVATE + WM_SETFOCUS to settle before Ctrl+A / typing.
                    precise_sleep(Duration::from_millis(12));
                }
                if *clear_first {
                    let _ = self.input.press_key_chord("Ctrl+A", 1)?;
                    precise_sleep(Duration::from_millis(3));
                    let _ = self.input.press_key_chord("Backspace", 1)?;
                    precise_sleep(Duration::from_millis(2));
                }
                let tn = self.input.type_text(text, *delay_ms)?;
                Ok((pt_out, merge_notes(note, tn)))
            })()),
            Action::PressKey { keys, repeat } => finish("press_key", (|| {
                let n = self.input.press_key_chord(keys, *repeat)?;
                Ok((None, n))
            })()),
            Action::KeyDown { key } => finish("key_down", (|| {
                let n = self.input.key_down(key)?;
                Ok((None, n))
            })()),
            Action::KeyUp { key } => finish("key_up", (|| {
                let n = self.input.key_up(key)?;
                Ok((None, n))
            })()),
            Action::UiaInvoke { ref_id } => finish("uia_invoke", (|| {
                let hwnd = self.resolve_ref_hwnd(ref_id)?;
                let cfg = self.input.enforce_window_authorized(hwnd, "uia_invoke")?;
                if cfg.dry_run {
                    return Ok((None, Some(format!("dry_run: uia_invoke {ref_id}"))));
                }
                if let Some(res) = self.win32_fast.try_native_action_invoke(ref_id) {
                    return Ok((None, Some(res?)));
                }
                let msg = self.uia.execute_pattern(
                    UiaPatternAction::Invoke {
                        ref_id: ref_id.clone(),
                    },
                    600,
                )?;
                Ok((None, Some(msg)))
            })()),
            Action::UiaSetValue { ref_id, value } => finish("uia_set_value", (|| {
                let is_ref = ref_id.starts_with('@');
                let hwnd = if is_ref {
                    self.resolve_ref_hwnd(ref_id)?
                } else {
                    target_hwnd.ok_or_else(|| {
                        anyhow!("Name-based uia_set_value '{ref_id}' requires a --target window")
                    })?
                };
                let cfg = self.input.enforce_window_authorized(hwnd, "uia_set_value")?;
                if cfg.dry_run {
                    return Ok((None, Some(format!("dry_run: uia_set_value {ref_id}"))));
                }
                if is_ref {
                    if let Some(res) = self.win32_fast.try_native_set_value(ref_id, value) {
                        return Ok((None, Some(res?)));
                    }
                    let msg = self.uia.execute_pattern(
                        UiaPatternAction::SetValue {
                            ref_id: ref_id.clone(),
                            value: value.clone(),
                        },
                        600,
                    )?;
                    Ok((None, Some(msg)))
                } else {
                    let msg = self.uia.execute_pattern(
                        UiaPatternAction::SetValueByName {
                            root_hwnd: hwnd,
                            name_contains: ref_id.clone(),
                            value: value.clone(),
                        },
                        800,
                    )?;
                    Ok((None, Some(msg)))
                }
            })()),
            Action::UiaToggle { ref_id } => finish("uia_toggle", (|| {
                let hwnd = self.resolve_ref_hwnd(ref_id)?;
                let cfg = self.input.enforce_window_authorized(hwnd, "uia_toggle")?;
                if cfg.dry_run {
                    return Ok((None, Some(format!("dry_run: uia_toggle {ref_id}"))));
                }
                if let Some(res) = self.win32_fast.try_native_action_invoke(ref_id) {
                    return Ok((None, Some(res?)));
                }
                let msg = self.uia.execute_pattern(
                    UiaPatternAction::Toggle {
                        ref_id: ref_id.clone(),
                    },
                    600,
                )?;
                Ok((None, Some(msg)))
            })()),
            Action::UiaSelect { ref_id } => finish("uia_select", (|| {
                let hwnd = self.resolve_ref_hwnd(ref_id)?;
                let cfg = self.input.enforce_window_authorized(hwnd, "uia_select")?;
                if cfg.dry_run {
                    return Ok((None, Some(format!("dry_run: uia_select {ref_id}"))));
                }
                let msg = self.uia.execute_pattern(
                    UiaPatternAction::Select {
                        ref_id: ref_id.clone(),
                    },
                    600,
                )?;
                Ok((None, Some(msg)))
            })()),
            Action::UiaExpand { ref_id, expand } => finish("uia_expand", (|| {
                let hwnd = self.resolve_ref_hwnd(ref_id)?;
                let cfg = self.input.enforce_window_authorized(hwnd, "uia_expand")?;
                if cfg.dry_run {
                    return Ok((None, Some(format!("dry_run: uia_expand {ref_id}"))));
                }
                let msg = self.uia.execute_pattern(
                    UiaPatternAction::Expand {
                        ref_id: ref_id.clone(),
                        expand: *expand,
                    },
                    600,
                )?;
                Ok((None, Some(msg)))
            })()),
            Action::UiaFocus { ref_id } => finish("uia_focus", (|| {
                let hwnd = self.resolve_ref_hwnd(ref_id)?;
                let cfg = self.input.enforce_window_authorized(hwnd, "uia_focus")?;
                if cfg.dry_run {
                    return Ok((None, Some(format!("dry_run: uia_focus {ref_id}"))));
                }
                let msg = self.uia.execute_pattern(
                    UiaPatternAction::Focus {
                        ref_id: ref_id.clone(),
                    },
                    600,
                )?;
                Ok((None, Some(msg)))
            })()),
            Action::FocusWindow { hwnd, title } => finish("focus_window", (|| {
                let target_hwnd = if let Some(h) = hwnd {
                    *h
                } else if let Some(q) = title {
                    find_window_by_title(q)
                        .ok_or_else(|| anyhow!("No window matching title '{q}'"))?
                        .hwnd
                } else {
                    return Err(anyhow!("focus_window requires either hwnd or title"));
                };
                let cfg = self.input.enforce_window_authorized(target_hwnd, "focus_window")?;
                if cfg.dry_run {
                    return Ok((None, Some(format!("dry_run: focus_window 0x{:X}", target_hwnd))));
                }
                focus_window_hwnd(target_hwnd)?;
                Ok((None, Some(format!("Focused window 0x{:X}", target_hwnd))))
            })()),
            Action::EnsureFocus {
                hwnd,
                title_contains,
                pid,
                auto_refocus,
            } => finish("ensure_focus", (|| {
                let is_fg_matched = || -> Option<u64> {
                    if title_contains.is_none() {
                        let (fg_h, fg_p) = crate::introspect::windows::fast_foreground_hwnd_pid()?;
                        let h_ok = hwnd.map(|h| fg_h == h).unwrap_or(true);
                        let p_ok = pid.map(|p| fg_p == p).unwrap_or(true);
                        return if h_ok && p_ok { Some(fg_h) } else { None };
                    }
                    let fg = get_foreground_window()?;
                    let h_ok = hwnd.map(|h| fg.hwnd == h).unwrap_or(true);
                    let p_ok = pid.map(|p| fg.pid == p).unwrap_or(true);
                    let t_ok = title_contains
                        .as_ref()
                        .map(|q| fg.title.to_ascii_lowercase().contains(&q.to_ascii_lowercase()))
                        .unwrap_or(true);
                    if h_ok && p_ok && t_ok { Some(fg.hwnd) } else { None }
                };
                if let Some(fg_h) = is_fg_matched() {
                    return Ok((None, Some(format!("Focus verified on 0x{:X}", fg_h))));
                }
                if !*auto_refocus {
                    return Err(anyhow!(
                        "Focus validation failed: foreground window is {:?} (auto_refocus=false)",
                        get_foreground_window().map(|w| (w.hwnd, w.title))
                    ));
                }
                let target_hwnd = if let Some(h) = hwnd {
                    *h
                } else if let Some(q) = title_contains {
                    find_window_by_title(q)
                        .ok_or_else(|| anyhow!("Cannot refocus: no window matching title '{q}'"))?
                        .hwnd
                } else if let Some(p) = pid {
                    list_windows()
                        .into_iter()
                        .find(|w| w.pid == *p)
                        .ok_or_else(|| anyhow!("Cannot refocus: no window for PID {p}"))?
                        .hwnd
                } else {
                    return Err(anyhow!("ensure_focus requires hwnd, title_contains, or pid"));
                };
                self.input.enforce_window_authorized(target_hwnd, "ensure_focus")?;
                focus_window_hwnd(target_hwnd)?;
                // SetForegroundWindow updates synchronously when allowed; check immediately (max 2ms
                // instead of wasting 20ms when Windows Foreground Lock blocks it!).
                for _ in 0..2 {
                    if let Some(fg_h) = is_fg_matched() {
                        return Ok((None, Some(format!("Refocused authorized window 0x{:X}", fg_h))));
                    }
                    precise_sleep(Duration::from_millis(1));
                }

                // Fallback for Windows Foreground Lock (background MCP/CLI process):
                // click a safe activation point on the authorized window's title bar (y + 12, x + width/3)
                // and wait until Windows confirms foreground activation.
                if let Some(win) = crate::introspect::windows::get_window_by_hwnd(target_hwnd) {
                    if !win.rect.is_empty() && !win.is_minimized {
                        let activate_pt = Point::new(
                            win.rect.x + (win.rect.width / 3).clamp(40, 220),
                            win.rect.y + 12,
                        );
                        let _ = self.input.click(activate_pt, crate::types::MouseButton::Left, 1, 0);
                        for _ in 0..25 {
                            if let Some(fg_h) = is_fg_matched() {
                                return Ok((
                                    None,
                                    Some(format!(
                                        "Activated authorized window 0x{:X} via title-bar click",
                                        fg_h
                                    )),
                                ));
                            }
                            precise_sleep(Duration::from_millis(1));
                        }
                    }
                }
                Err(anyhow!("Failed to restore foreground focus to 0x{:X}", target_hwnd))
            })()),
            Action::KeyScript {
                steps,
                verify_hwnd,
                inter_step_ms,
            } => finish("key_script", (|| {
                let has_sleep = steps.iter().any(|s| s.starts_with("sleep:"));
                // Fast path: compile the entire keyboard sequence into ONE atomic SendInput syscall!
                if *inter_step_ms == 0 && !has_sleep {
                    if let Some(expected) = verify_hwnd {
                        let fg = crate::introspect::windows::fast_foreground_hwnd_pid()
                            .map(|(h, _)| h)
                            .unwrap_or(0);
                        if fg != *expected {
                            return Err(anyhow!(
                                "KeyScript aborted before batch: foreground 0x{:X} != expected 0x{:X}",
                                fg,
                                expected
                            ));
                        }
                    }
                    let note = self.input.send_batched_key_script(steps)?;
                    return Ok((None, note));
                }

                for raw in steps {
                    if let Some(expected) = verify_hwnd {
                        let fg = crate::introspect::windows::fast_foreground_hwnd_pid()
                            .map(|(h, _)| h)
                            .unwrap_or(0);
                        if fg != *expected {
                            return Err(anyhow!(
                                "KeyScript aborted before '{}': foreground 0x{:X} != expected 0x{:X}",
                                raw,
                                fg,
                                expected
                            ));
                        }
                    }
                    if let Some(text) = raw.strip_prefix("type:") {
                        let _ = self.input.type_text(text, 0)?;
                    } else if let Some(ms_str) = raw.strip_prefix("sleep:") {
                        let ms: u64 = ms_str.trim().parse().unwrap_or(0);
                        if ms > 0 {
                            precise_sleep(Duration::from_millis(ms.min(2000)));
                        }
                    } else {
                        let _ = self.input.press_key_chord(raw, 1)?;
                    }
                    if *inter_step_ms > 0 {
                        precise_sleep(Duration::from_millis((*inter_step_ms).min(500)));
                    }
                }
                Ok((None, Some(format!("Executed {} key_script steps", steps.len()))))
            })()),
            Action::ClickOcrText {
                text,
                region,
                button,
                clicks,
            } => finish("click_ocr_text", (|| {
                let target = match region {
                    Some(r) => ObserveTarget::Rect { rect: *r },
                    None => ObserveTarget::Foreground,
                };
                let ocr = self.ocr_target(&target, false)?;
                let rect = find_ocr_text_rect(&ocr, text)
                    .ok_or_else(|| anyhow!("OCR text \"{}\" not found in target region", text))?;
                let center = rect.center();
                let n = self.input.click(center, *button, *clicks, 0)?;
                Ok((
                    Some(center),
                    merge_notes(Some(format!("Matched OCR \"{}\" at {:?}", text, rect)), n),
                ))
            })()),
            Action::WaitFor { condition } => finish("wait_for", (|| {
                let res = self.wait_for(condition)?;
                if res.satisfied {
                    Ok((res.matched_rect.map(|r| r.center()), Some(res.details)))
                } else {
                    Err(anyhow!("{}", res.details))
                }
            })()),
            Action::Sleep { ms } => finish("sleep", {
                thread::sleep(Duration::from_millis((*ms).min(10_000)));
                Ok((None, None))
            }),
        }
    }

    /// Zero-allocation ROI-scoped occluded-window smart settlement:
    /// Polls our cached `CreateDIBSection` via `PrintWindow` and hashes ONLY `roi_rel` in-place
    /// (ignoring ticking clocks, input carets, or button animations outside the content viewport).
    /// Adaptive sleep cadence avoids starving the target UI thread, and once settled we materialize
    /// ONLY the needed pixels directly from the already-hot DIBSection without calling `PrintWindow` again.
    fn wait_until_settled_occluded(
        &self,
        hwnd: u64,
        rect: Rect,
        roi_rel: Option<Rect>,
        extract_only_roi: bool,
        pre_hash: u64,
        opts: &SettleOptions,
    ) -> (bool, bool, Option<u64>, u64, Option<(RawFrame, u64)>) {
        if !opts.enabled {
            return (true, false, None, 0, None);
        }
        let start = Instant::now();
        let first_change_deadline =
            start + Duration::from_millis(opts.first_change_timeout_ms.clamp(20, 5000));
        let hard_deadline = start + Duration::from_millis(opts.max_wait_ms.clamp(40, 10_000));
        let quiet_dur = Duration::from_millis(opts.quiet_ms.clamp(15, 1000));

        let mut observed_change = false;
        let mut first_change_us: Option<u64> = None;
        let mut last_activity = start;
        let mut last_hash = pre_hash;
        let mut last_cap_us = 0u64;
        let mut have_polled = false;

        let materialize = |cap_us: u64, polled: bool| -> Option<(RawFrame, u64)> {
            if !polled {
                return None;
            }
            let sub = if extract_only_roi { roi_rel } else { None };
            self.capture
                .extract_cached_occluded_frame(rect, sub)
                .map(|f| (f, cap_us))
        };

        loop {
            let now = Instant::now();
            if now >= hard_deadline {
                return (
                    false,
                    observed_change,
                    first_change_us,
                    elapsed_us(start),
                    materialize(last_cap_us, have_polled),
                );
            }
            if !observed_change && now >= first_change_deadline {
                return (
                    true,
                    false,
                    None,
                    elapsed_us(start),
                    materialize(last_cap_us, have_polled),
                );
            }
            if observed_change && now.duration_since(last_activity) >= quiet_dur {
                return (
                    true,
                    true,
                    first_change_us,
                    elapsed_us(start),
                    materialize(last_cap_us, have_polled),
                );
            }

            let t0 = Instant::now();
            if let Ok(h) = self.capture.poll_window_occluded_hash(hwnd, rect, roi_rel) {
                last_cap_us = elapsed_us(t0);
                have_polled = true;
                if last_hash != 0 && h != last_hash {
                    if !observed_change {
                        observed_change = true;
                        first_change_us = Some(elapsed_us(start));
                    }
                    last_activity = Instant::now();
                }
                last_hash = h;
            }

            // Adaptive cadence: give the target app's compositor >=50% headroom so PrintWindow
            // polling never starves its network/render loop, and time the final verification poll
            // so it completes right as `quiet_dur` elapses rather than overshooting by a full VSync.
            let cap_ms = (last_cap_us / 1000).clamp(14, 32);
            let mut adaptive_ms = cap_ms.min(quiet_dur.as_millis().max(12) as u64);
            if observed_change {
                let rem_quiet = quiet_dur
                    .saturating_sub(Instant::now().duration_since(last_activity))
                    .as_millis() as u64;
                if rem_quiet == 0 {
                    continue;
                }
                let lead_sleep = rem_quiet.saturating_sub(cap_ms / 2);
                if lead_sleep == 0 {
                    continue;
                }
                adaptive_ms = adaptive_ms.min(lead_sleep.max(4));
            }
            precise_sleep(Duration::from_millis(adaptive_ms));
        }
    }

    /// Prompt-sentinel early settlement:
    /// Monitors ROI pixel changes (DXGI dirty rects or zero-alloc occluded PrintWindow hashing),
    /// runs incremental strip OCR on dirty updates once `min_settle_ms` has elapsed, and exits
    /// IMMEDIATELY with 0ms trailing silence wait as soon as any `stop_on_ocr_contains` needle
    /// appears in the newly added OCR lines. Falls back cleanly to `quiet_ms` quiescence if an
    /// unexpected reply or pager never emits the sentinel.
    fn wait_until_settled_sentinel(
        &self,
        target_hwnd: u64,
        window_rect: Rect,
        eff_crop: Option<Rect>,
        settle_region: Option<Rect>,
        use_occluded: bool,
        extract_only_roi: bool,
        pre_hash: u64,
        opts: &SettleOptions,
    ) -> (
        bool,
        bool,
        Option<u64>,
        u64,
        Option<(RawFrame, u64)>,
        Option<(OcrResult, u64)>,
    ) {
        let start = Instant::now();
        let first_change_deadline =
            start + Duration::from_millis(opts.first_change_timeout_ms.clamp(20, 5000));
        let hard_deadline = start + Duration::from_millis(opts.max_wait_ms.clamp(40, 10_000));
        let quiet_dur = Duration::from_millis(opts.quiet_ms.clamp(15, 1000));
        let min_settle = Duration::from_millis(opts.min_settle_ms.min(2000));
        let needles: Vec<String> = opts
            .stop_on_ocr_contains
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let baseline_lines: Vec<String> = self
            .last_ocr_lines
            .lock()
            .get(&target_hwnd)
            .cloned()
            .unwrap_or_default();

        let mut observed_change = false;
        let mut first_change_us: Option<u64> = None;
        let mut last_activity = start;
        let mut last_hash = pre_hash;
        let mut pending_ocr_eval = false;
        let mut latest_frame: Option<(RawFrame, u64)> = None;
        let mut latest_ocr: Option<(OcrResult, u64)> = None;

        let capture_and_ocr = |occluded: bool, last_cap_us: u64| -> Option<((RawFrame, u64), (OcrResult, u64))> {
            let (frame, cap_us) = if occluded {
                let sub = if extract_only_roi { eff_crop } else { None };
                let f = self.capture.extract_cached_occluded_frame(window_rect, sub)?;
                (f, last_cap_us)
            } else {
                let cap_rect = if extract_only_roi {
                    settle_region.unwrap_or(window_rect)
                } else {
                    window_rect
                };
                let t0 = Instant::now();
                let f = self.capture.capture_rect(cap_rect).ok()?;
                (f, elapsed_us(t0))
            };
            let ocr_holder = if !extract_only_roi {
                eff_crop.and_then(|rel| {
                    let abs = Rect::new(
                        frame.rect.x + rel.x.max(0),
                        frame.rect.y + rel.y.max(0),
                        rel.width,
                        rel.height,
                    );
                    frame.crop(abs)
                })
            } else {
                None
            };
            let ocr_target = ocr_holder.as_ref().unwrap_or(&frame);
            let t_ocr = Instant::now();
            let prev_cache = self.last_ocr_cache.lock().get(&target_hwnd).cloned();
            let (ocr_res, new_cache) =
                recognize_frame_incremental(ocr_target, prev_cache.as_ref()).ok()?;
            let ocr_us = elapsed_us(t_ocr);
            self.last_ocr_cache.lock().insert(target_hwnd, new_cache);
            Some(((frame, cap_us), (ocr_res, ocr_us)))
        };

        let mut last_cap_us = 0u64;
        loop {
            let now = Instant::now();
            if now >= hard_deadline {
                return (
                    false,
                    observed_change,
                    first_change_us,
                    elapsed_us(start),
                    latest_frame,
                    latest_ocr,
                );
            }
            if !observed_change && now >= first_change_deadline {
                return (
                    true,
                    false,
                    None,
                    elapsed_us(start),
                    latest_frame,
                    latest_ocr,
                );
            }

            let poll_t0 = Instant::now();
            let mut changed_now = false;
            if use_occluded {
                let t0 = Instant::now();
                if let Ok(h) = self
                    .capture
                    .poll_window_occluded_hash(target_hwnd, window_rect, eff_crop)
                {
                    last_cap_us = elapsed_us(t0);
                    if last_hash != 0 && h != last_hash {
                        changed_now = true;
                    }
                    last_hash = h;
                }
            } else {
                let poll = self.capture.poll_change(settle_region, 10);
                if poll.changed {
                    changed_now = true;
                }
            }

            if changed_now {
                if !observed_change {
                    observed_change = true;
                    first_change_us = Some(elapsed_us(start));
                }
                last_activity = Instant::now();
                pending_ocr_eval = true;
            }

            // Evaluate sentinel as soon as new pixels arrive and `min_settle_ms` has passed.
            if pending_ocr_eval && start.elapsed() >= min_settle {
                pending_ocr_eval = false;
                if let Some((f_pair, o_pair)) = capture_and_ocr(use_occluded, last_cap_us) {
                    let cur_lines: Vec<String> =
                        o_pair.0.lines.iter().map(|l| l.text.clone()).collect();
                    let (new_lines, _) = extract_ocr_diff_lines(&baseline_lines, &cur_lines);
                    // Check only the trailing 2 non-empty newly appeared lines so a wrapped prompt
                    // at the bottom triggers immediately while an older prompt near the top never
                    // causes premature exit on a partial render chunk.
                    let hit = new_lines
                        .iter()
                        .rev()
                        .filter(|ln| !ln.trim().is_empty())
                        .take(2)
                        .any(|ln| {
                            let low = ln.to_ascii_lowercase();
                            needles.iter().any(|n| low.contains(n))
                        });
                    latest_frame = Some(f_pair);
                    latest_ocr = Some(o_pair);
                    if hit {
                        return (
                            true,
                            true,
                            first_change_us,
                            elapsed_us(start),
                            latest_frame,
                            latest_ocr,
                        );
                    }
                }
            }

            if observed_change
                && start.elapsed() >= min_settle
                && Instant::now().duration_since(last_activity) >= quiet_dur
            {
                return (
                    true,
                    true,
                    first_change_us,
                    elapsed_us(start),
                    latest_frame,
                    latest_ocr,
                );
            }

            if use_occluded {
                let cap_ms = (last_cap_us / 1000).clamp(14, 28);
                precise_sleep(Duration::from_millis(cap_ms));
            } else if pending_ocr_eval && start.elapsed() < min_settle {
                let rem_min = min_settle.saturating_sub(start.elapsed());
                precise_sleep(rem_min.min(Duration::from_millis(10)));
            } else if !changed_now {
                let pace = Duration::from_millis(8);
                let spent = poll_t0.elapsed();
                if spent < pace {
                    precise_sleep(pace - spent);
                }
            }
        }
    }

    /// Condition-gated local Rust watcher with optional initial actions and sub-15ms local reflex rules:
    /// monitors ROI changes at <0.1ms DXGI idle cost, runs differential strip OCR only on dirty frames,
    /// fires emergency reflex rules without an LLM round-trip, and wakes the agent once a target pattern
    /// appears in newly rendered lines.
    pub fn watch(&self, req: &WatchRequest) -> Result<WatchResult> {
        let total_start = Instant::now();
        let resolved = resolve_observe_target(&req.target, &self.uia)?;
        self.enforce_observe_authorized(&req.target, resolved.target_hwnd, "watch")?;
        let target_hwnd = resolved.target_hwnd;
        if let Some(src) = req
            .uia_value_source
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self.watch_uia_value(req, target_hwnd, src, total_start);
        }
        let window_rect = resolved.capture_rect;
        let eff_crop = resolve_effective_ocr_crop(req.ocr_crop, req.ocr_crop_norm, window_rect);
        let roi_screen = match eff_crop {
            Some(rel) => window_rect.intersect(Rect::new(
                window_rect.x + rel.x.max(0),
                window_rect.y + rel.y.max(0),
                rel.width,
                rel.height,
            )),
            None => Some(window_rect),
        };
        let explicit_win = matches!(
            req.target,
            ObserveTarget::WindowHwnd { .. }
                | ObserveTarget::WindowTitle { .. }
                | ObserveTarget::ProcessName { .. }
        );
        let occ_roi = roi_screen.unwrap_or(window_rect);
        let use_occluded = target_hwnd != 0
            && (req.capture_occluded_window
                || (explicit_win && Self::is_window_roi_occluded(target_hwnd, occ_roi)))
            && crate::introspect::windows::is_window_responsive(target_hwnd, 25);

        let mut total_cap_us = 0u64;
        let mut total_ocr_us = 0u64;
        let mut ocr_runs = 0u32;
        let mut frames_polled = 0u32;
        let mut last_ocr_fast_path: Option<String> = None;

        // Ensure baseline lines exist for this HWND so old lines never trigger wake/reflex rules.
        // When `reset_baseline` is true, snapshot the live ROI right before `initial_actions`
        // so lines accumulated during the inter-turn gap do not trigger wake/reflex rules.
        let mut cur_known_lines: Vec<String> = if req.reset_baseline {
            Vec::new()
        } else {
            self.last_ocr_lines
                .lock()
                .get(&target_hwnd)
                .cloned()
                .unwrap_or_default()
        };
        let had_prior_baseline = !cur_known_lines.is_empty();
        if cur_known_lines.is_empty() {
            let t_cap = Instant::now();
            let base_frame_opt = if use_occluded {
                self.capture
                    .poll_window_occluded_hash(target_hwnd, window_rect, eff_crop)
                    .ok()
                    .and_then(|_| {
                        self.capture
                            .extract_cached_occluded_frame(window_rect, eff_crop)
                    })
            } else {
                self.capture
                    .capture_rect(roi_screen.unwrap_or(window_rect))
                    .ok()
            };
            total_cap_us += elapsed_us(t_cap);
            if let Some(bf) = base_frame_opt {
                let t_ocr = Instant::now();
                let prev_cache = self.last_ocr_cache.lock().get(&target_hwnd).cloned();
                if let Ok((res, new_cache)) =
                    recognize_frame_incremental(&bf, prev_cache.as_ref())
                {
                    total_ocr_us += elapsed_us(t_ocr);
                    ocr_runs += 1;
                    last_ocr_fast_path = res.fast_path.clone();
                    cur_known_lines = res.lines.iter().map(|l| l.text.clone()).collect();
                    self.last_ocr_cache.lock().insert(target_hwnd, new_cache);
                    self.last_ocr_lines
                        .lock()
                        .insert(target_hwnd, cur_known_lines.clone());
                }
            }
        }

        let wake_needles: Vec<(String, String)> = req
            .wake_on_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.clone(), s.to_ascii_lowercase()))
            .collect();
        let post_wake_needles: Vec<(String, String)> = req
            .post_wake_on_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.clone(), s.to_ascii_lowercase()))
            .collect();
        let post_wake_urgent_needles: Vec<(String, String)> = req
            .post_wake_urgent_on_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.clone(), s.to_ascii_lowercase()))
            .collect();
        let post_wake_echo_needles: Vec<String> = if req.post_wake_ignore_echo {
            collect_action_echo_needles(&req.initial_actions)
        } else {
            Vec::new()
        };
        let post_wake_target = req.post_wake_count.max(1);
        let mut post_wake_hits: u32 = 0;
        let mut accumulated_diff_lines: Vec<String> = Vec::new();

        // Pre-action inter-turn backlog check for OCR watch (mirrors watch_uia_value parity):
        // when we already have a cached OCR baseline and are not resetting baseline, inspect the
        // live frame before executing `initial_actions` so urgent backlog wakes can abort stale
        // queued actions when `skip_actions_on_backlog_wake` is set.
        if !req.reset_baseline
            && had_prior_baseline
            && (!wake_needles.is_empty()
                || (req.initial_actions.is_empty()
                    && (!post_wake_needles.is_empty() || !post_wake_urgent_needles.is_empty())))
        {
            let t_cap = Instant::now();
            let pre_frame_opt = if use_occluded {
                self.capture
                    .poll_window_occluded_hash(target_hwnd, window_rect, eff_crop)
                    .ok()
                    .and_then(|_| {
                        self.capture
                            .extract_cached_occluded_frame(window_rect, eff_crop)
                    })
            } else {
                self.capture
                    .capture_rect(roi_screen.unwrap_or(window_rect))
                    .ok()
            };
            total_cap_us += elapsed_us(t_cap);
            if let Some(pf) = pre_frame_opt {
                let t_ocr = Instant::now();
                let prev_cache = self.last_ocr_cache.lock().get(&target_hwnd).cloned();
                if let Ok((res, new_cache)) =
                    recognize_frame_incremental(&pf, prev_cache.as_ref())
                {
                    total_ocr_us += elapsed_us(t_ocr);
                    ocr_runs += 1;
                    last_ocr_fast_path = res.fast_path.clone();
                    let pre_lines: Vec<String> =
                        res.lines.iter().map(|l| l.text.clone()).collect();
                    self.last_ocr_cache.lock().insert(target_hwnd, new_cache);
                    let (backlog, _) = extract_ocr_diff_lines(&cur_known_lines, &pre_lines);
                    if !backlog.is_empty() {
                        cur_known_lines = pre_lines;
                        self.last_ocr_lines
                            .lock()
                            .insert(target_hwnd, cur_known_lines.clone());
                        accumulated_diff_lines.extend(backlog.iter().cloned());
                        if let Some(matched_pat) = evaluate_backlog_wakes(
                            &backlog,
                            &wake_needles,
                            &post_wake_urgent_needles,
                            &post_wake_needles,
                            &mut post_wake_hits,
                            post_wake_target,
                            req.initial_actions.is_empty(),
                        ) {
                            let t_act = Instant::now();
                            let initial_actions = if req.initial_actions.is_empty()
                                || req.skip_actions_on_backlog_wake
                            {
                                Vec::new()
                            } else {
                                self.execute_actions_with_target(
                                    &req.initial_actions,
                                    Some(target_hwnd),
                                )
                            };
                            let actions_us = if initial_actions.is_empty() {
                                0
                            } else {
                                elapsed_us(t_act)
                            };
                            return Ok(WatchResult {
                                matched: true,
                                idle_timed_out: false,
                                matched_pattern: Some(matched_pat),
                                reflex_triggered: None,
                                initial_actions,
                                reflex_actions: Vec::new(),
                                reflex_history: Vec::new(),
                                elapsed_us: elapsed_us(total_start),
                                actions_us,
                                total_cap_us,
                                total_ocr_us,
                                ocr_runs,
                                frames_polled: 1,
                                accumulated_diff_lines,
                                last_ocr_fast_path,
                            });
                        }
                    }
                }
            }
        }

        let mut last_hash = if use_occluded {
            self.capture
                .poll_window_occluded_hash(target_hwnd, window_rect, eff_crop)
                .unwrap_or(0)
        } else {
            let _ = self.capture.poll_change(roi_screen, 0);
            0
        };

        let t_act = Instant::now();
        let initial_actions = if req.initial_actions.is_empty() {
            Vec::new()
        } else {
            self.execute_actions_with_target(&req.initial_actions, Some(target_hwnd))
        };
        let actions_us = elapsed_us(t_act);

        let watch_start = Instant::now();
        let deadline =
            watch_start + Duration::from_millis(req.max_wait_ms.clamp(100, 300_000));
        let poll_ms = req.poll_interval_ms.clamp(8, 250) as u32;
        let min_wait = Duration::from_millis(req.min_wait_ms.min(5000));
        let post_match = Duration::from_millis(req.post_match_ms.min(500));

        let reflex_compiled: Vec<(usize, Vec<String>, Vec<String>)> = req
            .reflex_rules
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                (
                    idx,
                    r.match_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                    r.exclude_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                )
            })
            .collect();

        // Zero-gap inter-turn backlog check: if we already have a cached OCR baseline from a prior
        // step/watch turn and are continuing to watch without initial actions (and not resetting
        // baseline), immediately inspect the current live frame so events that arrived during the
        // inter-turn thinking gap wake in ~25ms instead of timing out!
        let mut pending_eval =
            !req.reset_baseline && had_prior_baseline && req.initial_actions.is_empty();
        let mut skip_next_coalesce = pending_eval;
        let mut last_dxgi_roi_hash: u64 = 0;
        let mut last_dxgi_stage_hash: u64 = if !use_occluded {
            roi_screen
                .and_then(|r| self.capture.poll_dxgi_roi_hash(r))
                .unwrap_or(0)
        } else {
            0
        };
        let mut cur_occluded = use_occluded;
        let idle_wake_dur = req
            .idle_wake_ms
            .map(|ms| Duration::from_millis(ms.clamp(100, 300_000)));
        let mut last_new_line_at = watch_start;
        let suppress_compiled: Vec<(Vec<String>, Vec<String>)> = req
            .reflex_rules
            .iter()
            .map(|r| {
                (
                    r.suppress_on_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                    r.unsuppress_on_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                )
            })
            .collect();
        let mut suppressed_until: Vec<Option<Option<Instant>>> = vec![None; req.reflex_rules.len()];
        let mut reflex_last_fired: Vec<Option<Instant>> = vec![None; req.reflex_rules.len()];
        let mut reflex_fire_counts: Vec<u32> = vec![0; req.reflex_rules.len()];
        let mut reflex_history: Vec<ReflexTriggerEvent> = Vec::new();

        let mut run_ocr_diff = |occluded: bool, dxgi_hash: &mut u64| -> Vec<String> {
            let t_cap = Instant::now();
            let frame_opt = if occluded {
                self.capture
                    .extract_cached_occluded_frame(window_rect, eff_crop)
            } else {
                self.capture
                    .capture_rect(roi_screen.unwrap_or(window_rect))
                    .ok()
            };
            total_cap_us += elapsed_us(t_cap);
            let Some(frame) = frame_opt else {
                return Vec::new();
            };
            if !occluded {
                let h = fast_frame_hash(&frame.bgra);
                if *dxgi_hash != 0 && h == *dxgi_hash {
                    return Vec::new();
                }
                *dxgi_hash = h;
            }
            let t_ocr = Instant::now();
            let prev_cache = self.last_ocr_cache.lock().get(&target_hwnd).cloned();
            let Ok((res, new_cache)) = recognize_frame_incremental(&frame, prev_cache.as_ref())
            else {
                return Vec::new();
            };
            total_ocr_us += elapsed_us(t_ocr);
            ocr_runs += 1;
            last_ocr_fast_path = res.fast_path.clone();
            let cur_lines: Vec<String> = res.lines.iter().map(|l| l.text.clone()).collect();
            self.last_ocr_cache.lock().insert(target_hwnd, new_cache);
            let (fresh, _) = extract_ocr_diff_lines(&cur_known_lines, &cur_lines);
            if !fresh.is_empty() {
                cur_known_lines = cur_lines;
                self.last_ocr_lines
                    .lock()
                    .insert(target_hwnd, cur_known_lines.clone());
                accumulated_diff_lines.extend(fresh.iter().cloned());
            }
            fresh
        };

        while Instant::now() < deadline {
            frames_polled += 1;
            let poll_t0 = Instant::now();

            // Dynamically re-check 5-point ROI Z-order occlusion (~8us via WindowFromPoint) so if
            // another window covers ANY corner or edge of the target ROI mid-watch, we seamlessly
            // switch to PrintWindow instead of leaking foreign foreground pixels via DXGI!
            if explicit_win && target_hwnd != 0 && !req.capture_occluded_window {
                let now_occ = Self::is_window_roi_occluded(target_hwnd, occ_roi);
                if now_occ != cur_occluded {
                    cur_occluded = now_occ;
                    if cur_occluded {
                        last_hash = self
                            .capture
                            .poll_window_occluded_hash(target_hwnd, window_rect, eff_crop)
                            .unwrap_or(0);
                    } else {
                        let _ = self.capture.poll_change(roi_screen, 0);
                        last_dxgi_roi_hash = 0;
                        last_dxgi_stage_hash = roi_screen
                            .and_then(|r| self.capture.poll_dxgi_roi_hash(r))
                            .unwrap_or(0);
                    }
                }
            }

            let mut changed = false;
            if !pending_eval {
                if cur_occluded {
                    if let Ok(h) = self
                        .capture
                        .poll_window_occluded_hash(target_hwnd, window_rect, eff_crop)
                    {
                        if last_hash != 0 && h != last_hash {
                            changed = true;
                        }
                        last_hash = h;
                    }
                } else {
                    let rem = deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .clamp(1, poll_ms as u128) as u32;
                    if self.capture.poll_change(roi_screen, rem).changed {
                        // Zero-allocation in-place staging ROI hash check (~0.5ms): reject
                        // SwapChain full-window presents caused by outside-ROI animations/clocks
                        // BEFORE paying the 18ms coalesce sleep or 4MB frame readback!
                        let roi_changed = if let Some(r) = roi_screen {
                            if let Some(sh) = self.capture.poll_dxgi_roi_hash(r) {
                                if last_dxgi_stage_hash != 0 && sh == last_dxgi_stage_hash {
                                    false
                                } else {
                                    last_dxgi_stage_hash = sh;
                                    true
                                }
                            } else {
                                true
                            }
                        } else {
                            true
                        };
                        if roi_changed {
                            changed = true;
                        }
                    }
                }
            }

            if changed {
                pending_eval = true;
            }

            if pending_eval && (skip_next_coalesce || watch_start.elapsed() >= min_wait) {
                pending_eval = false;
                if skip_next_coalesce {
                    skip_next_coalesce = false;
                } else {
                    // Brief 18ms burst coalesce so multi-line combat/server frames paint together.
                    precise_sleep(Duration::from_millis(18));
                    if explicit_win && target_hwnd != 0 && !req.capture_occluded_window {
                        let now_occ = Self::is_window_roi_occluded(target_hwnd, occ_roi);
                        if now_occ && !cur_occluded {
                            cur_occluded = true;
                        }
                    }
                    if cur_occluded {
                        if let Ok(h) = self
                            .capture
                            .poll_window_occluded_hash(target_hwnd, window_rect, eff_crop)
                        {
                            last_hash = h;
                        }
                    } else {
                        let _ = self.capture.poll_change(roi_screen, 0);
                        if let Some(r) = roi_screen {
                            if let Some(sh) = self.capture.poll_dxgi_roi_hash(r) {
                                last_dxgi_stage_hash = sh;
                            }
                        }
                    }
                }

                let fresh = run_ocr_diff(cur_occluded, &mut last_dxgi_roi_hash);
                if !fresh.is_empty() {
                    last_new_line_at = Instant::now();
                    let fresh_low: Vec<String> =
                        fresh.iter().map(|s| s.to_ascii_lowercase()).collect();
                    let now = Instant::now();
                    update_reflex_suppressions(
                        &fresh_low,
                        &req.reflex_rules,
                        &suppress_compiled,
                        &mut suppressed_until,
                        now,
                    );

                    let eligible_rules: Vec<bool> = req
                        .reflex_rules
                        .iter()
                        .enumerate()
                        .map(|(idx, rule)| {
                            if is_reflex_suppressed(suppressed_until[idx], now) {
                                return false;
                            }
                            if rule.max_triggers > 0 && reflex_fire_counts[idx] >= rule.max_triggers {
                                return false;
                            }
                            if rule.cooldown_ms > 0 {
                                if let Some(prev_at) = reflex_last_fired[idx] {
                                    if prev_at.elapsed() < Duration::from_millis(rule.cooldown_ms) {
                                        return false;
                                    }
                                }
                            }
                            true
                        })
                        .collect();

                    // Three-stage same-frame precedence:
                    // 1) Stopping reflexes (stop_after == true) always win first (<15ms).
                    // 2) Wake patterns (wake_on_contains) win before continuous maintenance rules
                    //    so obsolete `continue` rules never fire on an already-terminating frame.
                    // 3) Continuous maintenance reflexes (stop_after == false) fire only on
                    //    steady-state non-terminating frames.
                    match decide_watch_frame(
                        &fresh,
                        &fresh_low,
                        &req.reflex_rules,
                        &reflex_compiled,
                        &eligible_rules,
                        &wake_needles,
                        &post_wake_urgent_needles,
                        &post_wake_needles,
                        &post_wake_echo_needles,
                        &mut post_wake_hits,
                        post_wake_target,
                    ) {
                        WatchFrameDecision::StopReflex { rule_idx, line } => {
                            let rule = &req.reflex_rules[rule_idx];
                            let reflex_actions = self
                                .execute_actions_with_target(&rule.actions, Some(target_hwnd));
                            reflex_fire_counts[rule_idx] += 1;
                            reflex_last_fired[rule_idx] = Some(Instant::now());
                            reflex_history.push(ReflexTriggerEvent {
                                rule_name: rule.name.clone(),
                                matched_line: line,
                                at_ms: elapsed_us(total_start) / 1000,
                                stopped: true,
                                actions: reflex_actions.clone(),
                            });
                            return Ok(WatchResult {
                                matched: true,
                                idle_timed_out: false,
                                matched_pattern: None,
                                reflex_triggered: Some(rule.name.clone()),
                                initial_actions,
                                reflex_actions,
                                reflex_history,
                                elapsed_us: elapsed_us(total_start),
                                actions_us,
                                total_cap_us,
                                total_ocr_us,
                                ocr_runs,
                                frames_polled,
                                accumulated_diff_lines,
                                last_ocr_fast_path,
                            });
                        }
                        WatchFrameDecision::Wake { pattern } => {
                            if !post_match.is_zero() {
                                precise_sleep(post_match);
                                if explicit_win && target_hwnd != 0 && !req.capture_occluded_window
                                {
                                    cur_occluded =
                                        Self::is_window_roi_occluded(target_hwnd, occ_roi);
                                }
                                let trailing_dirty = if cur_occluded {
                                    self.capture
                                        .poll_window_occluded_hash(
                                            target_hwnd,
                                            window_rect,
                                            eff_crop,
                                        )
                                        .map(|h| {
                                            let c = h != last_hash;
                                            last_hash = h;
                                            c
                                        })
                                        .unwrap_or(false)
                                } else {
                                    self.capture.poll_change(roi_screen, 0).changed
                                };
                                if trailing_dirty {
                                    let _ = run_ocr_diff(cur_occluded, &mut last_dxgi_roi_hash);
                                }
                            }
                            return Ok(WatchResult {
                                matched: true,
                                idle_timed_out: false,
                                matched_pattern: Some(pattern),
                                reflex_triggered: None,
                                initial_actions,
                                reflex_actions: Vec::new(),
                                reflex_history,
                                elapsed_us: elapsed_us(total_start),
                                actions_us,
                                total_cap_us,
                                total_ocr_us,
                                ocr_runs,
                                frames_polled,
                                accumulated_diff_lines,
                                last_ocr_fast_path,
                            });
                        }
                        WatchFrameDecision::ContinueReflexes(hits) => {
                            for (rule_idx, line) in hits {
                                let rule = &req.reflex_rules[rule_idx];
                                let reflex_actions = self
                                    .execute_actions_with_target(&rule.actions, Some(target_hwnd));
                                reflex_fire_counts[rule_idx] += 1;
                                reflex_last_fired[rule_idx] = Some(Instant::now());
                                last_new_line_at = Instant::now();
                                reflex_history.push(ReflexTriggerEvent {
                                    rule_name: rule.name.clone(),
                                    matched_line: line,
                                    at_ms: elapsed_us(total_start) / 1000,
                                    stopped: false,
                                    actions: reflex_actions,
                                });
                            }
                        }
                        WatchFrameDecision::None => {}
                    }
                }
            }

            // Inactivity guard: if `idle_wake_ms` elapses with zero new OCR lines after
            // `min_wait_ms`, exit early so callers don't stall until `max_wait_ms`.
            if let Some(idle_dur) = idle_wake_dur {
                if !pending_eval
                    && watch_start.elapsed() >= min_wait
                    && last_new_line_at.elapsed() >= idle_dur
                {
                    return Ok(WatchResult {
                        matched: false,
                        idle_timed_out: true,
                        matched_pattern: None,
                        reflex_triggered: None,
                        initial_actions,
                        reflex_actions: Vec::new(),
                        reflex_history,
                        elapsed_us: elapsed_us(total_start),
                        actions_us,
                        total_cap_us,
                        total_ocr_us,
                        ocr_runs,
                        frames_polled,
                        accumulated_diff_lines,
                        last_ocr_fast_path,
                    });
                }
            }

            let rem_deadline = deadline.saturating_duration_since(Instant::now());
            if rem_deadline.is_zero() {
                break;
            }
            let poll_dur = Duration::from_millis(poll_ms as u64);
            if cur_occluded {
                precise_sleep(poll_dur.min(rem_deadline));
            } else if pending_eval && !skip_next_coalesce && watch_start.elapsed() < min_wait {
                // Sleep through `min_wait` cleanly instead of busy-spinning on pending_eval.
                let wait_min = min_wait.saturating_sub(watch_start.elapsed());
                precise_sleep(wait_min.min(poll_dur).min(rem_deadline));
            } else if !pending_eval && !changed {
                // Pace fast returns from `poll_change` caused by desktop frames outside `roi_screen`.
                let spent = poll_t0.elapsed();
                if spent < poll_dur {
                    precise_sleep((poll_dur - spent).min(rem_deadline));
                }
            }
        }

        Ok(WatchResult {
            matched: false,
            idle_timed_out: false,
            matched_pattern: None,
            reflex_triggered: None,
            initial_actions,
            reflex_actions: Vec::new(),
            reflex_history,
            elapsed_us: elapsed_us(total_start),
            actions_us,
            total_cap_us,
            total_ocr_us,
            ocr_runs,
            frames_polled,
            accumulated_diff_lines,
            last_ocr_fast_path,
        })
    }

    /// Zero-OCR, background-safe watch loop that polls a UIA `ValuePattern` node directly
    /// (e.g., an AccessKit/WinUI/ARIA live text buffer) instead of capturing pixels or running OCR.
    fn watch_uia_value(
        &self,
        req: &WatchRequest,
        target_hwnd: u64,
        src: &str,
        total_start: Instant,
    ) -> Result<WatchResult> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let is_ref = src.starts_with("@e");
        if is_ref {
            let rh = self.resolve_ref_hwnd(src)?;
            self.enforce_observe_authorized(&req.target, rh, "watch_uia_value")?;
        }
        let read_raw = || -> Result<(u64, String, String, u64)> {
            let val = if is_ref {
                self.uia.read_value(Some(src.to_string()), target_hwnd, None, 400)?
            } else {
                self.uia.read_value(None, target_hwnd, Some(src.to_string()), 400)?
            };
            let mut hasher = DefaultHasher::new();
            val.value.hash(&mut hasher);
            let h = hasher.finish();
            Ok((h, val.name, val.value, val.elapsed_us))
        };

        let mut total_uia_us = 0u64;
        let mut uia_reads = 0u32;
        let mut frames_polled = 0u32;

        // Read once up front to resolve the canonical node name (so `@e56` and `"Terminal output"`
        // share the same `(hwnd, node_name)` baseline with `observe`/`step --read-value`) and to
        // capture the pre-action snapshot when `reset_baseline` or cold start applies.
        let mut node_name = src.to_string();
        let mut last_hash = 0u64;
        let mut cur_known_lines: Vec<String> = Vec::new();
        let mut had_prior_baseline = false;

        let mut accumulated_diff_lines: Vec<String> = Vec::new();
        let wake_needles: Vec<(String, String)> = req
            .wake_on_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.clone(), s.to_ascii_lowercase()))
            .collect();
        let post_wake_needles: Vec<(String, String)> = req
            .post_wake_on_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.clone(), s.to_ascii_lowercase()))
            .collect();
        let post_wake_urgent_needles: Vec<(String, String)> = req
            .post_wake_urgent_on_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.clone(), s.to_ascii_lowercase()))
            .collect();
        let post_wake_echo_needles: Vec<String> = if req.post_wake_ignore_echo {
            collect_action_echo_needles(&req.initial_actions)
        } else {
            Vec::new()
        };
        let post_wake_target = req.post_wake_count.max(1);
        let mut post_wake_hits: u32 = 0;

        if let Ok((h, resolved_name, raw_val, us)) = read_raw() {
            total_uia_us += us;
            uia_reads += 1;
            node_name = resolved_name;
            if !req.reset_baseline {
                if let Some(prev) = self
                    .last_uia_value_lines
                    .lock()
                    .get(&(target_hwnd, node_name.clone()))
                    .cloned()
                {
                    if !prev.is_empty() {
                        cur_known_lines = prev;
                        had_prior_baseline = true;
                    }
                }
            }
            let pre_lines = split_uia_value_lines(&raw_val);
            if had_prior_baseline {
                // Separate inter-turn backlog from post-action fresh output:
                // - Always surface backlog lines in `accumulated_diff_lines`.
                // - Always evaluate `wake_needles` against unseen backlog (unless `--fresh` /
                //   `reset_baseline` was set); if matched, execute any `initial_actions` first
                //   and return immediately so inter-turn wake events are never missed.
                // - Never fire `reflex_rules` on stale pre-action backlog!
                let backlog = extract_exact_text_diff_lines(&cur_known_lines, &pre_lines);
                last_hash = h;
                cur_known_lines = pre_lines;
                self.last_uia_value_lines
                    .lock()
                    .insert((target_hwnd, node_name.clone()), cur_known_lines.clone());
                if !backlog.is_empty() {
                    accumulated_diff_lines.extend(backlog.iter().cloned());
                    if let Some(matched_pat) = evaluate_backlog_wakes(
                        &backlog,
                        &wake_needles,
                        &post_wake_urgent_needles,
                        &post_wake_needles,
                        &mut post_wake_hits,
                        post_wake_target,
                        req.initial_actions.is_empty(),
                    ) {
                        let t_act = Instant::now();
                        let initial_actions = if req.initial_actions.is_empty()
                            || req.skip_actions_on_backlog_wake
                        {
                            Vec::new()
                        } else {
                            self.execute_actions_with_target(&req.initial_actions, Some(target_hwnd))
                        };
                        let actions_us = if initial_actions.is_empty() {
                            0
                        } else {
                            elapsed_us(t_act)
                        };
                        let post_match_backlog = Duration::from_millis(req.post_match_ms.min(500));
                        if !initial_actions.is_empty() && !post_match_backlog.is_zero() {
                            precise_sleep(post_match_backlog);
                            if let Ok((h2, resolved_name2, raw_val2, us2)) = read_raw() {
                                total_uia_us += us2;
                                if h2 != last_hash {
                                    node_name = resolved_name2;
                                    uia_reads += 1;
                                    let cur_lines2 = split_uia_value_lines(&raw_val2);
                                    let diff2 = extract_exact_text_diff_lines(
                                        &cur_known_lines,
                                        &cur_lines2,
                                    );
                                    if !diff2.is_empty() {
                                        cur_known_lines = cur_lines2;
                                        self.last_uia_value_lines.lock().insert(
                                            (target_hwnd, node_name.clone()),
                                            cur_known_lines.clone(),
                                        );
                                        accumulated_diff_lines.extend(diff2);
                                    }
                                }
                            }
                        }
                        return Ok(WatchResult {
                            matched: true,
                            idle_timed_out: false,
                            matched_pattern: Some(matched_pat),
                            reflex_triggered: None,
                            initial_actions,
                            reflex_actions: Vec::new(),
                            reflex_history: Vec::new(),
                            elapsed_us: elapsed_us(total_start),
                            actions_us,
                            total_cap_us: 0,
                            total_ocr_us: total_uia_us,
                            ocr_runs: uia_reads,
                            frames_polled: 1,
                            accumulated_diff_lines,
                            last_ocr_fast_path: Some("uia_value_event".to_string()),
                        });
                    }
                }
            } else {
                last_hash = h;
                cur_known_lines = pre_lines;
                self.last_uia_value_lines
                    .lock()
                    .insert((target_hwnd, node_name.clone()), cur_known_lines.clone());
            }
        } else if !req.reset_baseline {
            if let Some(prev) = self
                .last_uia_value_lines
                .lock()
                .get(&(target_hwnd, node_name.clone()))
                .cloned()
            {
                if !prev.is_empty() {
                    cur_known_lines = prev;
                }
            }
        }

        // Subscribe to event-driven UIA_ValueValuePropertyId notifications BEFORE initial_actions
        // so even immediate responses wake in < 1ms with 0% idle polling CPU.
        let value_sub = self
            .uia
            .subscribe_value_changed(
                if is_ref { Some(src.to_string()) } else { None },
                target_hwnd,
                if is_ref { None } else { Some(src.to_string()) },
                250,
            )
            .ok();

        let t_act = Instant::now();
        let initial_actions = if req.initial_actions.is_empty() {
            Vec::new()
        } else {
            self.execute_actions_with_target(&req.initial_actions, Some(target_hwnd))
        };
        let actions_us = elapsed_us(t_act);

        let watch_start = Instant::now();
        let deadline =
            watch_start + Duration::from_millis(req.max_wait_ms.clamp(100, 300_000));
        let poll_ms = req.poll_interval_ms.clamp(8, 250);
        let min_wait = Duration::from_millis(req.min_wait_ms.min(5000));
        let post_match = Duration::from_millis(req.post_match_ms.min(500));

        let reflex_compiled: Vec<(usize, Vec<String>, Vec<String>)> = req
            .reflex_rules
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                (
                    idx,
                    r.match_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                    r.exclude_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                )
            })
            .collect();

        let mut pending_eval = false;
        let idle_wake_dur = req
            .idle_wake_ms
            .map(|ms| Duration::from_millis(ms.clamp(100, 300_000)));
        let mut last_new_line_at = watch_start;
        let suppress_compiled: Vec<(Vec<String>, Vec<String>)> = req
            .reflex_rules
            .iter()
            .map(|r| {
                (
                    r.suppress_on_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                    r.unsuppress_on_contains
                        .iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase())
                        .collect(),
                )
            })
            .collect();
        let mut suppressed_until: Vec<Option<Option<Instant>>> = vec![None; req.reflex_rules.len()];
        let mut reflex_last_fired: Vec<Option<Instant>> = vec![None; req.reflex_rules.len()];
        let mut reflex_fire_counts: Vec<u32> = vec![0; req.reflex_rules.len()];
        let mut reflex_history: Vec<ReflexTriggerEvent> = Vec::new();
        let mut saw_event = false;
        let fast_path = Some(
            if value_sub.is_some() {
                "uia_value_event"
            } else {
                "uia_value"
            }
            .to_string(),
        );

        while Instant::now() < deadline {
            frames_polled += 1;
            let poll_t0 = Instant::now();

            let mut fresh: Vec<String> = Vec::new();
            if pending_eval || watch_start.elapsed() >= min_wait {
                if let Ok((h, resolved_name, raw_val, us)) = read_raw() {
                    total_uia_us += us;
                    if pending_eval || h != last_hash {
                        pending_eval = false;
                        last_hash = h;
                        node_name = resolved_name;
                        uia_reads += 1;
                        let cur_lines = split_uia_value_lines(&raw_val);
                        let diff = extract_exact_text_diff_lines(&cur_known_lines, &cur_lines);
                        if !diff.is_empty() {
                            cur_known_lines = cur_lines;
                            self.last_uia_value_lines.lock().insert(
                                (target_hwnd, node_name.clone()),
                                cur_known_lines.clone(),
                            );
                            accumulated_diff_lines.extend(diff.iter().cloned());
                            fresh = diff;
                        }
                    }
                }
            }

            if !fresh.is_empty() {
                last_new_line_at = Instant::now();
                let fresh_low: Vec<String> =
                    fresh.iter().map(|s| s.to_ascii_lowercase()).collect();
                let now = Instant::now();
                update_reflex_suppressions(
                    &fresh_low,
                    &req.reflex_rules,
                    &suppress_compiled,
                    &mut suppressed_until,
                    now,
                );
                let eligible_rules: Vec<bool> = req
                    .reflex_rules
                    .iter()
                    .enumerate()
                    .map(|(idx, rule)| {
                        if is_reflex_suppressed(suppressed_until[idx], now) {
                            return false;
                        }
                        if rule.max_triggers > 0 && reflex_fire_counts[idx] >= rule.max_triggers {
                            return false;
                        }
                        if rule.cooldown_ms > 0 {
                            if let Some(prev_at) = reflex_last_fired[idx] {
                                if prev_at.elapsed() < Duration::from_millis(rule.cooldown_ms) {
                                    return false;
                                }
                            }
                        }
                        true
                    })
                    .collect();

                match decide_watch_frame(
                    &fresh,
                    &fresh_low,
                    &req.reflex_rules,
                    &reflex_compiled,
                    &eligible_rules,
                    &wake_needles,
                    &post_wake_urgent_needles,
                    &post_wake_needles,
                    &post_wake_echo_needles,
                    &mut post_wake_hits,
                    post_wake_target,
                ) {
                    WatchFrameDecision::StopReflex { rule_idx, line } => {
                        let rule = &req.reflex_rules[rule_idx];
                        let reflex_actions =
                            self.execute_actions_with_target(&rule.actions, Some(target_hwnd));
                        reflex_fire_counts[rule_idx] += 1;
                        reflex_last_fired[rule_idx] = Some(Instant::now());
                        reflex_history.push(ReflexTriggerEvent {
                            rule_name: rule.name.clone(),
                            matched_line: line,
                            at_ms: elapsed_us(total_start) / 1000,
                            stopped: true,
                            actions: reflex_actions.clone(),
                        });
                        if !post_match.is_zero() {
                            precise_sleep(post_match);
                            if let Ok((h, resolved_name, raw_val, us)) = read_raw() {
                                total_uia_us += us;
                                if h != last_hash {
                                    node_name = resolved_name;
                                    uia_reads += 1;
                                    let cur_lines = split_uia_value_lines(&raw_val);
                                    let diff =
                                        extract_exact_text_diff_lines(&cur_known_lines, &cur_lines);
                                    if !diff.is_empty() {
                                        cur_known_lines = cur_lines;
                                        self.last_uia_value_lines.lock().insert(
                                            (target_hwnd, node_name.clone()),
                                            cur_known_lines.clone(),
                                        );
                                        accumulated_diff_lines.extend(diff);
                                    }
                                }
                            }
                        }
                        return Ok(WatchResult {
                            matched: true,
                            idle_timed_out: false,
                            matched_pattern: None,
                            reflex_triggered: Some(rule.name.clone()),
                            initial_actions,
                            reflex_actions,
                            reflex_history,
                            elapsed_us: elapsed_us(total_start),
                            actions_us,
                            total_cap_us: 0,
                            total_ocr_us: total_uia_us,
                            ocr_runs: uia_reads,
                            frames_polled,
                            accumulated_diff_lines,
                            last_ocr_fast_path: fast_path,
                        });
                    }
                    WatchFrameDecision::Wake { pattern } => {
                        if !post_match.is_zero() {
                            precise_sleep(post_match);
                            if let Ok((h, resolved_name, raw_val, us)) = read_raw() {
                                total_uia_us += us;
                                if h != last_hash {
                                    node_name = resolved_name;
                                    uia_reads += 1;
                                    let cur_lines = split_uia_value_lines(&raw_val);
                                    let diff =
                                        extract_exact_text_diff_lines(&cur_known_lines, &cur_lines);
                                    if !diff.is_empty() {
                                        cur_known_lines = cur_lines;
                                        self.last_uia_value_lines.lock().insert(
                                            (target_hwnd, node_name.clone()),
                                            cur_known_lines.clone(),
                                        );
                                        accumulated_diff_lines.extend(diff);
                                    }
                                }
                            }
                        }
                        return Ok(WatchResult {
                            matched: true,
                            idle_timed_out: false,
                            matched_pattern: Some(pattern),
                            reflex_triggered: None,
                            initial_actions,
                            reflex_actions: Vec::new(),
                            reflex_history,
                            elapsed_us: elapsed_us(total_start),
                            actions_us,
                            total_cap_us: 0,
                            total_ocr_us: total_uia_us,
                            ocr_runs: uia_reads,
                            frames_polled,
                            accumulated_diff_lines,
                            last_ocr_fast_path: fast_path,
                        });
                    }
                    WatchFrameDecision::ContinueReflexes(hits) => {
                        for (rule_idx, line) in hits {
                            let rule = &req.reflex_rules[rule_idx];
                            let reflex_actions =
                                self.execute_actions_with_target(&rule.actions, Some(target_hwnd));
                            reflex_fire_counts[rule_idx] += 1;
                            reflex_last_fired[rule_idx] = Some(Instant::now());
                            last_new_line_at = Instant::now();
                            reflex_history.push(ReflexTriggerEvent {
                                rule_name: rule.name.clone(),
                                matched_line: line,
                                at_ms: elapsed_us(total_start) / 1000,
                                stopped: false,
                                actions: reflex_actions,
                            });
                        }
                    }
                    WatchFrameDecision::None => {}
                }
            }

            if let Some(idle_dur) = idle_wake_dur {
                if watch_start.elapsed() >= min_wait && last_new_line_at.elapsed() >= idle_dur {
                    return Ok(WatchResult {
                        matched: false,
                        idle_timed_out: true,
                        matched_pattern: None,
                        reflex_triggered: None,
                        initial_actions,
                        reflex_actions: Vec::new(),
                        reflex_history,
                        elapsed_us: elapsed_us(total_start),
                        actions_us,
                        total_cap_us: 0,
                        total_ocr_us: total_uia_us,
                        ocr_runs: uia_reads,
                        frames_polled,
                        accumulated_diff_lines,
                        last_ocr_fast_path: fast_path,
                    });
                }
            }

            let rem_deadline = deadline.saturating_duration_since(Instant::now());
            if rem_deadline.is_zero() {
                break;
            }
            if let Some(ref sub) = value_sub {
                let fallback_ms = if saw_event { 1000 } else { 250 };
                let mut wait_cap = rem_deadline.min(Duration::from_millis(fallback_ms));
                if watch_start.elapsed() < min_wait {
                    wait_cap = wait_cap.min(min_wait.saturating_sub(watch_start.elapsed()));
                } else if let Some(idle_dur) = idle_wake_dur {
                    let rem_idle = idle_dur.saturating_sub(last_new_line_at.elapsed());
                    wait_cap = wait_cap.min(rem_idle.max(Duration::from_millis(5)));
                }
                if sub.wait_timeout(wait_cap) {
                    saw_event = true;
                }
            } else {
                let poll_dur = Duration::from_millis(poll_ms);
                let spent = poll_t0.elapsed();
                if spent < poll_dur {
                    precise_sleep((poll_dur - spent).min(rem_deadline));
                }
            }
        }

        Ok(WatchResult {
            matched: false,
            idle_timed_out: false,
            matched_pattern: None,
            reflex_triggered: None,
            initial_actions,
            reflex_actions: Vec::new(),
            reflex_history,
            elapsed_us: elapsed_us(total_start),
            actions_us,
            total_cap_us: 0,
            total_ocr_us: total_uia_us,
            ocr_runs: uia_reads,
            frames_polled,
            accumulated_diff_lines,
            last_ocr_fast_path: fast_path,
        })
    }

    /// Zero-pixel settlement waiting on a UIA `ValuePattern` node directly (~0.1-0.2ms per read),
    /// with optional instant prompt/ready sentinel early-exit (`stop_on_ocr_contains`).
    /// Works even when the target window is occluded or minimized (`IsIconic=true`).
    fn wait_until_settled_uia_value(
        &self,
        target_hwnd: u64,
        src: &str,
        pre_hash: u64,
        pre_lines: &[String],
        value_sub: Option<crate::introspect::uia::UiaValueSubscription>,
        opts: &SettleOptions,
    ) -> (bool, bool, Option<u64>, u64, Option<UiaNodeValue>) {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let t0 = Instant::now();
        if !opts.enabled {
            return (true, false, None, 0, None);
        }

        let is_ref = src.starts_with("@e");
        let stop_needles: Vec<String> = opts
            .stop_on_ocr_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let read_val = || -> Option<(u64, UiaNodeValue)> {
            let val = if is_ref {
                self.uia
                    .read_value(Some(src.to_string()), target_hwnd, None, 250)
                    .ok()?
            } else {
                self.uia
                    .read_value(None, target_hwnd, Some(src.to_string()), 250)
                    .ok()?
            };
            let mut hasher = DefaultHasher::new();
            val.value.hash(&mut hasher);
            Some((hasher.finish(), val))
        };

        let first_wait = Duration::from_millis(opts.first_change_timeout_ms.clamp(20, 3000));
        let quiet_ms = Duration::from_millis(opts.quiet_ms.clamp(20, 1000));
        let min_settle = Duration::from_millis(opts.min_settle_ms.min(2000));
        let max_wait = Duration::from_millis(opts.max_wait_ms.clamp(100, 10_000));
        let poll_interval = Duration::from_millis(12);

        let mut last_hash = pre_hash;
        let mut last_val: Option<UiaNodeValue> = None;
        let mut observed_change = false;
        let mut first_change_us: Option<u64> = None;
        let mut last_change_at = t0;

        loop {
            let elapsed = t0.elapsed();
            if elapsed >= max_wait {
                return (false, observed_change, first_change_us, elapsed_us(t0), last_val);
            }
            if let Some((h, val)) = read_val() {
                if h != last_hash {
                    last_hash = h;
                    if !observed_change {
                        observed_change = true;
                        first_change_us = Some(elapsed_us(t0));
                    }
                    last_change_at = Instant::now();
                    // Instant sentinel early exit (0 ms trailing quiet wait!) when a ready/prompt
                    // token appears on the newly appended trailing lines after `min_settle`.
                    if !stop_needles.is_empty() && elapsed >= min_settle {
                        let cur_lines = split_uia_value_lines(&val.value);
                        let diff = extract_exact_text_diff_lines(pre_lines, &cur_lines);
                        let hit = diff.iter().rev().take(2).any(|line| {
                            let low = line.to_ascii_lowercase();
                            stop_needles.iter().any(|n| low.contains(n.as_str()))
                        });
                        if hit {
                            return (true, true, first_change_us, elapsed_us(t0), Some(val));
                        }
                    }
                    last_val = Some(val);
                } else if last_val.is_none() {
                    last_val = Some(val);
                }
            }
            if observed_change {
                if elapsed >= min_settle && last_change_at.elapsed() >= quiet_ms {
                    return (true, true, first_change_us, elapsed_us(t0), last_val);
                }
            } else if elapsed >= first_wait {
                return (true, false, None, elapsed_us(t0), last_val);
            }
            if let Some(ref sub) = value_sub {
                let rem_max = max_wait.saturating_sub(t0.elapsed());
                let next_boundary = if observed_change {
                    let rem_quiet = quiet_ms.saturating_sub(last_change_at.elapsed());
                    let rem_min = min_settle.saturating_sub(t0.elapsed());
                    rem_quiet.max(rem_min)
                } else {
                    first_wait.saturating_sub(t0.elapsed())
                };
                let wait_dur = next_boundary
                    .min(rem_max)
                    .min(Duration::from_millis(30))
                    .max(Duration::from_millis(2));
                let _ = sub.wait_timeout(wait_dur);
            } else {
                precise_sleep(poll_interval);
            }
        }
    }

    /// Flagship compound primitive:
    /// Act (1..N actions) -> Event-Driven Smart Settlement (ROI-scoped DXGI, Occluded PrintWindow,
    /// or Prompt-Sentinel Early Exit) -> Parallel Deep Observe (reusing settled frame/OCR!) ->
    /// Stall Detection, all in ONE atomic round-trip!
    pub fn step(&self, req: &StepRequest) -> Result<StepResult> {
        let total_start = Instant::now();

        let pre_event_seq = self.events.current_seq();
        let pre_fg = get_foreground_window().map(|w| w.hwnd).unwrap_or(0);
        let pre_ax_sig = self.last_ax_sig.load(Ordering::Relaxed);

        let resolved_target = resolve_observe_target(&req.observe.target, &self.uia).ok();
        let target_hwnd_pre = resolved_target.as_ref().map(|r| r.target_hwnd).unwrap_or(0);
        self.enforce_observe_authorized(&req.observe.target, target_hwnd_pre, "step")?;
        let window_rect = resolved_target.as_ref().map(|r| r.capture_rect);
        let eff_crop = window_rect.and_then(|wr| req.observe.effective_ocr_crop(wr));
        // Scope settlement strictly to `effective_ocr_crop` when provided (for BOTH DXGI and occluded PrintWindow)
        // so ticking clocks, status bars, or button fades outside the content viewport never cause false wakes!
        let settle_region = match (window_rect, eff_crop) {
            (Some(wr), Some(rel)) if !rel.is_empty() => Some(Rect::new(
                wr.x + rel.x.max(0),
                wr.y + rel.y.max(0),
                rel.width.min(wr.width.saturating_sub(rel.x.max(0))).max(1),
                rel.height.min(wr.height.saturating_sub(rel.y.max(0))).max(1),
            )),
            (wr, _) => wr,
        };
        let target_hwnd = resolved_target.as_ref().map(|r| r.target_hwnd).unwrap_or(0);
        let target_pid = resolved_target
            .as_ref()
            .and_then(|r| r.target_window.as_ref().map(|w| w.pid))
            .filter(|&p| p != 0);
        let explicit_win = matches!(
            req.observe.target,
            ObserveTarget::WindowHwnd { .. }
                | ObserveTarget::WindowTitle { .. }
                | ObserveTarget::ProcessName { .. }
        );
        let occ_check_roi = if !req.observe.include_image {
            settle_region.or(window_rect)
        } else {
            window_rect
        };
        let uia_value_settle_src: Option<String> = if req.settle.enabled
            && !req.observe.uia_read_values.is_empty()
            && !req.observe.include_image
            && !req.observe.include_ocr
            && target_hwnd != 0
        {
            req.observe
                .uia_read_values
                .iter()
                .map(|s| s.trim())
                .find(|s| !s.is_empty())
                .map(|s| s.to_string())
        } else {
            None
        };
        let use_occluded_settle = uia_value_settle_src.is_none()
            && target_hwnd != 0
            && (req.observe.capture_occluded_window
                || (explicit_win
                    && occ_check_roi
                        .map(|r| Self::is_window_roi_occluded(target_hwnd, r))
                        .unwrap_or(false)))
            && crate::introspect::windows::is_window_responsive(target_hwnd, 25);

        let mut uia_value_sub: Option<crate::introspect::uia::UiaValueSubscription> = None;
        let mut uia_pre_lines: Vec<String> = Vec::new();
        let pre_hash = if let Some(ref src) = uia_value_settle_src {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            let is_ref = src.starts_with("@e");
            let val = if is_ref {
                self.uia
                    .read_value(Some(src.clone()), target_hwnd, None, 250)
                    .ok()
            } else {
                self.uia
                    .read_value(None, target_hwnd, Some(src.clone()), 250)
                    .ok()
            };
            // Subscribe BEFORE execute_actions so even immediate < 2ms local echoes wake cleanly.
            uia_value_sub = self
                .uia
                .subscribe_value_changed(
                    if is_ref { Some(src.clone()) } else { None },
                    target_hwnd,
                    if is_ref { None } else { Some(src.clone()) },
                    200,
                )
                .ok();
            val.map(|v| {
                if !req.settle.stop_on_ocr_contains.is_empty() {
                    uia_pre_lines = split_uia_value_lines(&v.value);
                }
                let mut hasher = DefaultHasher::new();
                v.value.hash(&mut hasher);
                hasher.finish()
            })
            .unwrap_or(0)
        } else if use_occluded_settle {
            window_rect
                .and_then(|r| {
                    self.capture
                        .poll_window_occluded_hash(target_hwnd, r, eff_crop)
                        .ok()
                })
                .unwrap_or(0)
        } else {
            let _ = self.capture.poll_change(settle_region, 0);
            if req.settle.enabled && req.settle.stop_on_ocr_contains.is_empty() {
                settle_region
                    .and_then(|r| self.capture.poll_dxgi_roi_hash(r))
                    .unwrap_or_else(|| self.capture.last_frame_hash())
            } else {
                self.capture.last_frame_hash()
            }
        };

        let t_act = Instant::now();
        let actions = self.execute_actions_with_target(&req.actions, Some(target_hwnd));
        let actions_us = elapsed_us(t_act);

        let extract_only_roi = !req.observe.include_image && eff_crop.is_some();
        let mut prefetched_uia_value: Option<(String, UiaNodeValue)> = None;
        let (settled, observed_change, first_change_us, settle_us, prefetched_frame, prefetched_ocr) =
            if let Some(ref src) = uia_value_settle_src {
                let (s, o, f, su, pv) = self.wait_until_settled_uia_value(
                    target_hwnd,
                    src,
                    pre_hash,
                    &uia_pre_lines,
                    uia_value_sub,
                    &req.settle,
                );
                if let Some(v) = pv {
                    prefetched_uia_value = Some((src.clone(), v));
                }
                (s, o, f, su, None, None)
            } else if req.settle.enabled && !req.settle.stop_on_ocr_contains.is_empty() {
                if let Some(wr) = window_rect {
                    self.wait_until_settled_sentinel(
                        target_hwnd,
                        wr,
                        eff_crop,
                        settle_region,
                        use_occluded_settle,
                        extract_only_roi,
                        pre_hash,
                        &req.settle,
                    )
                } else {
                    let (s, o, f, su) = self.wait_until_settled_for_pid(
                        settle_region,
                        target_pid,
                        pre_event_seq,
                        &req.settle,
                    );
                    (s, o, f, su, None, None)
                }
            } else if use_occluded_settle {
                if let Some(r) = window_rect {
                    let (s, o, f, su, pf) = self.wait_until_settled_occluded(
                        target_hwnd,
                        r,
                        eff_crop,
                        extract_only_roi,
                        pre_hash,
                        &req.settle,
                    );
                    (s, o, f, su, pf, None)
                } else {
                    let (s, o, f, su) = self.wait_until_settled_for_pid(
                        settle_region,
                        target_pid,
                        pre_event_seq,
                        &req.settle,
                    );
                    (s, o, f, su, None, None)
                }
            } else if let Some(roi) = settle_region {
                let (s, o, f, su, pf) = self.wait_until_settled_dxgi_roi(
                    roi,
                    target_pid,
                    pre_event_seq,
                    pre_hash,
                    !req.observe.include_uia,
                    extract_only_roi,
                    &req.settle,
                );
                (s, o, f, su, pf, None)
            } else {
                let (s, o, f, su) = self.wait_until_settled_for_pid(
                    settle_region,
                    target_pid,
                    pre_event_seq,
                    &req.settle,
                );
                (s, o, f, su, None, None)
            };

        if self.flight_recorder.is_running() {
            let label = actions
                .first()
                .map(|a| format!("step:{}", a.action))
                .unwrap_or_else(|| "step".into());
            self.flight_recorder
                .record_bookmark_if_running(&self.capture, &self.events, &label);
        }

        let prefetched_is_crop = prefetched_frame.is_some() && extract_only_roi;
        let mut observation = self.observe_inner(
            &req.observe,
            prefetched_frame,
            prefetched_is_crop,
            prefetched_ocr,
            prefetched_uia_value,
        )?;
        observation.timing.actions_us = actions_us;
        observation.timing.first_change_us = first_change_us;
        observation.timing.settle_us = settle_us;
        observation.timing.total_us = elapsed_us(total_start);

        // Anti-stall change verification: did pixels, dirty rects, foreground window, or AX tree change?
        let post_hash = self.capture.last_frame_hash();
        let post_fg = get_foreground_window().map(|w| w.hwnd).unwrap_or(0);
        let post_ax_sig = self.last_ax_sig.load(Ordering::Relaxed);
        let state_changed = observed_change
            || (pre_hash != 0 && post_hash != pre_hash)
            || post_fg != pre_fg
            || (pre_ax_sig != 0 && post_ax_sig != pre_ax_sig)
            || !observation.dirty_rects.is_empty();

        if !req.actions.is_empty() {
            if state_changed {
                self.no_op_streak.store(0, Ordering::Relaxed);
                observation.diagnostics.no_op_streak = 0;
            } else {
                let streak = self.no_op_streak.fetch_add(1, Ordering::Relaxed) + 1;
                observation.diagnostics.no_op_streak = streak;
                if streak >= 2 {
                    observation.diagnostics.warnings.push(format!(
                        "STALL WARNING: {} consecutive steps produced zero visual, focus, or AX tree change. Check focus, occlusion, disabled controls, modal dialogs, or Admin/UIPI elevation.",
                        streak
                    ));
                }
            }
        }

        // Propagate any action warnings directly into observation diagnostics so the agent sees them immediately.
        for a in &actions {
            if !a.ok {
                if let Some(note) = &a.note {
                    observation
                        .diagnostics
                        .warnings
                        .push(format!("Action #{} ({}) failed: {}", a.index, a.action, note));
                }
            } else if let Some(note) = &a.note {
                if note.starts_with("Warning:") {
                    observation.diagnostics.warnings.push(note.clone());
                }
            }
        }

        Ok(StepResult {
            actions,
            settled,
            observed_change,
            state_changed,
            observation,
        })
    }

    /// Helper to compute hash of a live frame directly (used by benchmarks/tests).
    pub fn quick_capture_hash(&self, rect: Rect) -> Result<u64> {
        let f = self.capture.capture_rect(rect)?;
        Ok(fast_frame_hash(&f.bgra))
    }

    /// Multi-process / multi-window causal workspace observer:
    /// Introspects ALL matching / authorized windows across separate processes into one unified
    /// `@e1..@eN` reference namespace, computes cross-process causal deltas against the previous
    /// workspace snapshot, and optionally renders a multi-window Set-of-Marks contact sheet!
    pub fn observe_workspace(&self, opts: &WorkspaceObserveOptions) -> Result<WorkspaceObserveResult> {
        let start = Instant::now();
        let mut diagnostics = Diagnostics {
            no_op_streak: self.no_op_streak.load(Ordering::Relaxed),
            ..Default::default()
        };

        let all_wins = list_windows();
        let has_explicit_filter = !opts.pids.is_empty()
            || !opts.process_names.is_empty()
            || !opts.title_patterns.is_empty();
        let has_guardrails = self.input.has_explicit_guardrails();
        let gcfg = self.input.get_guardrails();
        let expanded_filter_pids: HashSet<u32> = if !opts.pids.is_empty() {
            if gcfg.include_child_processes {
                self.forensics.expand_descendant_pids(&opts.pids)
            } else {
                opts.pids.iter().copied().collect()
            }
        } else {
            HashSet::new()
        };

        let pnames_lower: Vec<String> = opts
            .process_names
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let titles_lower: Vec<String> = opts
            .title_patterns
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        let strict_obs = gcfg.restrict_observe_to_authorized && has_guardrails;
        let force_authorized_only = opts.authorized_only || strict_obs;
        let vd_rect = crate::dpi::virtual_desktop_rect();
        let mut matched_wins: Vec<WindowInfo> = Vec::new();
        for w in all_wins {
            // Skip transient system popup windows (`#32768`, `ComboLBox`, `tooltips_class32`);
            // `win32_fast` already surfaces their items directly inside their owner window!
            if crate::introspect::windows::is_transient_popup_window_hwnd(w.hwnd) {
                continue;
            }
            // Skip intentionally offscreen-parked ghost palettes (e.g. VBE Locals/Watches parked at -20000,-20000).
            if !opts.include_offscreen
                && !w.is_minimized
                && !w.rect.is_empty()
                && w.rect.intersect(vd_rect).is_none()
            {
                continue;
            }
            if has_explicit_filter {
                let pid_m = expanded_filter_pids.contains(&w.pid);
                let pn_m = !pnames_lower.is_empty()
                    && pnames_lower
                        .iter()
                        .any(|q| !q.is_empty() && w.process_name.to_ascii_lowercase().contains(q));
                let tt_m = !titles_lower.is_empty()
                    && titles_lower
                        .iter()
                        .any(|q| !q.is_empty() && w.title.to_ascii_lowercase().contains(q));
                if !(pid_m || pn_m || tt_m) {
                    continue;
                }
                if force_authorized_only && has_guardrails {
                    if self
                        .input
                        .enforce_window_authorized(w.hwnd, "observe_workspace")
                        .is_err()
                    {
                        continue;
                    }
                }
                matched_wins.push(w);
            } else if force_authorized_only && has_guardrails {
                if self
                    .input
                    .enforce_window_authorized(w.hwnd, "observe_workspace")
                    .is_ok()
                {
                    matched_wins.push(w);
                }
            } else if matched_wins.len() < 6 {
                matched_wins.push(w);
            }
        }

        let unique_pids: HashSet<u32> = matched_wins.iter().map(|w| w.pid).collect();
        let process_count = unique_pids.len();

        let mut next_ref = 1usize;
        self.win32_fast.begin_generation();
        let mut first_uia = true;
        let max_nodes = opts.max_nodes_per_window.clamp(15, 600);

        let mut prev_map = self.last_workspace_ax.lock();
        let mut next_map: HashMap<u64, (WindowInfo, AxTreeSnapshot)> =
            HashMap::with_capacity(matched_wins.len());

        let cur_hwnd_set: HashSet<u64> = matched_wins.iter().map(|w| w.hwnd).collect();
        let mut closed_windows = Vec::new();
        let mut causal_summary = Vec::new();

        for (old_hwnd, (old_w, _)) in prev_map.iter() {
            if !cur_hwnd_set.contains(old_hwnd) {
                let desc = format!(
                    "0x{:X} pid={} [{}] \"{}\"",
                    old_w.hwnd, old_w.pid, old_w.process_name, old_w.title
                );
                closed_windows.push(desc.clone());
                causal_summary.push(format!("[CLOSED] {desc}"));
            }
        }

        let mut new_windows = Vec::new();
        let mut entries = Vec::with_capacity(matched_wins.len());
        let mut blocked_pids: HashSet<u32> = HashSet::new();
        let mut visual_targets: Vec<(WindowInfo, AxTreeSnapshot, bool)> = Vec::new();
        let mut any_changed = !closed_windows.is_empty();
        let need_visual = opts.include_contact_sheet || opts.include_visual_audit;

        for w in matched_wins {
            if w.is_hung {
                diagnostics.target_window_hung = true;
                diagnostics.warnings.push(format!(
                    "Window 0x{:X} pid={} \"{}\" appears HUNG (IsHungAppWindow=true)",
                    w.hwnd, w.pid, w.title
                ));
            }
            if w.is_elevated == Some(true) && !self.self_elevated {
                diagnostics.target_window_elevated = true;
            }

            let mut snap_opt: Option<(AxTreeSnapshot, String)> = None;
            let mut cur_pump_blocked = w.is_hung;
            if !w.is_minimized {
                let force_fast = matches!(opts.introspect_mode, IntrospectMode::Win32Fast);
                if matches!(opts.introspect_mode, IntrospectMode::Auto | IntrospectMode::Win32Fast) {
                    if let Ok(Some((mut snap, islands, nr))) = self.win32_fast.try_snapshot_with_offset(
                        w.hwnd,
                        max_nodes,
                        opts.include_offscreen,
                        force_fast,
                        next_ref,
                        true,
                    ) {
                        next_ref = nr;
                        let pump_blocked = snap
                            .nodes
                            .first()
                            .and_then(|n| n.expand_state.as_deref())
                            == Some("message_pump:blocked");
                        cur_pump_blocked |= pump_blocked;
                        let mut btag = if pump_blocked {
                            String::from("win32_fast(pump_blocked)")
                        } else {
                            String::from("win32_fast")
                        };
                        if !pump_blocked
                            && !force_fast
                            && !islands.is_empty()
                            && snap.nodes.len() < max_nodes as usize
                        {
                            for isl_hwnd in islands {
                                let rem = (max_nodes as usize)
                                    .saturating_sub(snap.nodes.len())
                                    .max(10) as u32;
                                if let Ok(isl_snap) = self.snapshot_uia_island(
                                    UiaQueryOptions {
                                        root_hwnd: isl_hwnd,
                                        max_depth: 12,
                                        max_nodes: rem,
                                        budget_ms: 85,
                                        include_offscreen: opts.include_offscreen,
                                        start_ref_index: next_ref,
                                        merge_generation: !first_uia,
                                    },
                                    300,
                                ) {
                                    first_uia = false;
                                    let already_has_root =
                                        snap.nodes.iter().any(|x| x.hwnd == isl_hwnd);
                                    for mut n in isl_snap.nodes {
                                        if n.ref_id.is_some() {
                                            next_ref += 1;
                                        }
                                        if n.depth == 0 && already_has_root && n.hwnd == isl_hwnd {
                                            continue;
                                        }
                                        n.depth = n.depth.saturating_add(1);
                                        snap.nodes.push(n);
                                    }
                                    btag = String::from("win32_fast+uia_island");
                                }
                            }
                        }
                        snap_opt = Some((snap, btag));
                    }
                }
                if snap_opt.is_none()
                    && !cur_pump_blocked
                    && !matches!(opts.introspect_mode, IntrospectMode::Win32Fast)
                    && crate::introspect::windows::is_window_responsive(w.hwnd, 25)
                {
                    if let Ok(snap) = self.uia.snapshot(
                        UiaQueryOptions {
                            root_hwnd: w.hwnd,
                            max_depth: 12,
                            max_nodes,
                            budget_ms: 85,
                            include_offscreen: opts.include_offscreen,
                            start_ref_index: next_ref,
                            merge_generation: !first_uia,
                        },
                        300,
                    ) {
                        first_uia = false;
                        let added_refs = snap.nodes.iter().filter(|n| n.ref_id.is_some()).count();
                        next_ref += added_refs;
                        snap_opt = Some((snap, "uia".into()));
                    }
                } else if snap_opt.is_none() {
                    cur_pump_blocked = true;
                }
            }

            if cur_pump_blocked {
                blocked_pids.insert(w.pid);
                if !w.is_hung {
                    diagnostics.target_window_hung = true;
                    diagnostics.warnings.push(format!(
                        "Window 0x{:X} pid={} \"{}\" UI message pump is BLOCKED/UNRESPONSIVE (inspected via zero-message kernel mode)",
                        w.hwnd, w.pid, w.title
                    ));
                }
            }

            let (snap, backend) = snap_opt.unwrap_or_else(|| {
                (
                    AxTreeSnapshot {
                        generation: 0,
                        root_hwnd: w.hwnd,
                        root_title: w.title.clone(),
                        nodes: Vec::new(),
                        total_visited: 0,
                        truncated: false,
                        elapsed_us: 0,
                    },
                    if w.is_minimized {
                        "minimized".into()
                    } else if w.is_hung {
                        "hung".into()
                    } else {
                        "none".into()
                    },
                )
            });

            // Surface sibling Z-order overlay culling count when an overlay covers native controls.
            if let Some(exp) = snap.nodes.first().and_then(|n| n.expand_state.as_deref()) {
                if let Some(cnt) = exp.strip_prefix("sibling_occluded:") {
                    causal_summary.push(format!(
                        "[OVERLAY_OCCLUSION] PID {} 0x{:X} \"{}\": {} lower-Z native child control(s) culled underneath sibling overlay",
                        w.pid, w.hwnd, w.title, cnt
                    ));
                }
            }

            let prev_entry = prev_map.get(&w.hwnd);
            let is_new = prev_entry.is_none();
            let mut delta_highlights = Vec::new();
            let mut win_changed = is_new;

            if is_new {
                let desc = format!(
                    "0x{:X} pid={} [{}] \"{}\"",
                    w.hwnd, w.pid, w.process_name, w.title
                );
                new_windows.push(desc.clone());
                causal_summary.push(format!("[NEW] {desc} ({} nodes)", snap.nodes.len()));
            } else if let Some((prev_w, prev_snap)) = prev_entry {
                if prev_w.title != w.title {
                    delta_highlights.push(format!("title \"{}\" -> \"{}\"", prev_w.title, w.title));
                }
                if prev_w.is_minimized != w.is_minimized {
                    delta_highlights.push(format!("minimized {} -> {}", prev_w.is_minimized, w.is_minimized));
                }
                if prev_w.is_foreground != w.is_foreground && w.is_foreground {
                    delta_highlights.push("gained *FOREGROUND*".into());
                }
                if prev_w.rect != w.rect {
                    delta_highlights.push(format!(
                        "moved/resized ({},{}) {}x{} -> ({},{}) {}x{}",
                        prev_w.rect.x,
                        prev_w.rect.y,
                        prev_w.rect.width,
                        prev_w.rect.height,
                        w.rect.x,
                        w.rect.y,
                        w.rect.width,
                        w.rect.height
                    ));
                }
                let prev_blocked = prev_snap
                    .nodes
                    .first()
                    .and_then(|n| n.expand_state.as_deref())
                    == Some("message_pump:blocked");
                if !prev_blocked && cur_pump_blocked {
                    delta_highlights.push("UI MESSAGE PUMP BLOCKED (deadlock / sync wait)".into());
                } else if prev_blocked && !cur_pump_blocked {
                    delta_highlights.push("UI MESSAGE PUMP UNBLOCKED (responsive)".into());
                }
                summarize_node_deltas(prev_snap, &snap, &mut delta_highlights);
                if !delta_highlights.is_empty() {
                    win_changed = true;
                    causal_summary.push(format!(
                        "[PID {} 0x{:X} \"{}\"] {}",
                        w.pid,
                        w.hwnd,
                        w.title,
                        delta_highlights.join(" | ")
                    ));
                }
            }
            any_changed |= win_changed;

            // Compress unchanged windows in diff/digest mode to minimize LLM context tokens & loop time!
            let ax_text = if opts.compact_unchanged
                && !win_changed
                && matches!(opts.ax_format, AxFormat::Diff | AxFormat::Digest)
            {
                String::new()
            } else {
                match opts.ax_format {
                    AxFormat::Diff => match prev_entry {
                        Some((_, prev_snap)) => format_ax_diff(prev_snap, &snap),
                        None => format_ax_compact(&snap),
                    },
                    AxFormat::Digest => format_eval_digest(prev_entry.map(|(_, ps)| ps), &snap),
                    AxFormat::Compact | AxFormat::Json => format_ax_compact(&snap),
                }
            };

            if need_visual && !w.is_minimized && !w.rect.is_empty() {
                visual_targets.push((w.clone(), snap.clone(), cur_pump_blocked));
            }

            next_map.insert(w.hwnd, (w.clone(), snap));
            entries.push(WorkspaceWindowEntry {
                window: w,
                changed: win_changed,
                is_new,
                introspect_backend: backend,
                ax_text,
                delta_highlights,
            });
        }

        *prev_map = next_map;
        drop(prev_map);

        let cursor = get_cursor_state();
        if let Some(clip) = cursor.clip_rect {
            diagnostics.warnings.push(format!(
                "OS cursor is confined by ClipCursor to ({},{} {}x{})",
                clip.x, clip.y, clip.width, clip.height
            ));
        }

        // Run ~3us OS Process Forensics across all active workspace PIDs + child processes (and catch crashes!).
        let mut active_pid_list: Vec<u32> = unique_pids.iter().copied().collect();
        if gcfg.include_child_processes && !active_pid_list.is_empty() {
            let expanded = self.forensics.expand_descendant_pids(&active_pid_list);
            active_pid_list = expanded.into_iter().collect();
        }
        let (process_telemetry, forensics_alerts) = if opts.include_forensics {
            self.forensics.sample_pids(&active_pid_list, &blocked_pids)
        } else {
            (Vec::new(), Vec::new())
        };
        for alert in forensics_alerts {
            causal_summary.push(alert.clone());
            diagnostics.warnings.push(alert);
            any_changed = true;
        }

        // Parallel visual capture + Visual-vs-Geometry Anomaly Oracle (blank surfaces + orphaned overlays).
        let mut visual_anomalies: Vec<VisualAnomaly> = Vec::new();
        if need_visual {
            let win_slice: Vec<WindowInfo> = entries.iter().map(|e| e.window.clone()).collect();
            visual_anomalies.extend(detect_orphaned_overlays(&win_slice, &cursor));
        }

        let mut contact_tiles: Vec<(RawFrame, String)> = Vec::new();
        if need_visual && !visual_targets.is_empty() {
            let want_sheet = opts.include_contact_sheet;
            let want_audit = opts.include_visual_audit || opts.include_contact_sheet;
            if !want_sheet && want_audit {
                // Fast 1-frame DXGI audit (~0.8ms total instead of N per-window PrintWindow calls!).
                let mut union = Rect::default();
                for (w, _, _) in &visual_targets {
                    if let Some(vis) = w.rect.intersect(vd_rect) {
                        union = union.union(vis);
                    }
                }
                if !union.is_empty() {
                    if let Ok(frame) = self.capture.capture_rect(union) {
                        for (w, snap, _) in &visual_targets {
                            visual_anomalies.extend(audit_snapshot_surfaces(&frame, w, snap));
                        }
                    }
                }
            } else {
                let cap_results: Vec<(Option<(RawFrame, String)>, Vec<VisualAnomaly>)> =
                    thread::scope(|s| {
                        let handles: Vec<_> = visual_targets
                            .iter()
                            .map(|(w, snap, cur_pump_blocked)| {
                                s.spawn(move || {
                                    // Never call PrintWindow (WM_PRINT) on an unresponsive/deadlocked HWND; use DWM capture!
                                    let frame_res = if !*cur_pump_blocked {
                                        self.capture
                                            .capture_window_occluded(w.hwnd, w.rect)
                                            .or_else(|_| self.capture.capture_rect(w.rect))
                                    } else {
                                        self.capture.capture_rect(w.rect)
                                    };
                                    let Ok(mut frame) = frame_res else {
                                        return (None, Vec::new());
                                    };
                                    // Run blank-surface pixel uniformity check BEFORE drawing SoM boxes!
                                    let anoms = if want_audit {
                                        audit_snapshot_surfaces(&frame, w, snap)
                                    } else {
                                        Vec::new()
                                    };
                                    let tile = if want_sheet {
                                        draw_som_overlay(
                                            &mut frame.bgra,
                                            frame.width,
                                            frame.height,
                                            frame.rect,
                                            &snap.nodes,
                                        );
                                        let label =
                                            format!("PID {} 0x{:X} {}", w.pid, w.hwnd, w.title);
                                        Some((frame, label))
                                    } else {
                                        None
                                    };
                                    (tile, anoms)
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().unwrap_or((None, Vec::new())))
                            .collect()
                    });
                for (tile_opt, anoms) in cap_results {
                    if let Some(t) = tile_opt {
                        contact_tiles.push(t);
                    }
                    visual_anomalies.extend(anoms);
                }
            }
        }

        for anom in &visual_anomalies {
            let line = format!(
                "[VISUAL_ANOMALY:{}] pid={} 0x{:X} {}",
                anom.kind, anom.pid, anom.hwnd, anom.details
            );
            causal_summary.push(line.clone());
            diagnostics.warnings.push(line);
            any_changed = true;
        }

        let contact_sheet = if opts.include_contact_sheet && !contact_tiles.is_empty() {
            compose_contact_sheet(&contact_tiles, 0, opts.max_width)
                .ok()
                .and_then(|sheet_frame| {
                    encode_frame(&sheet_frame, ImageFormat::Jpeg, 80, opts.max_width).ok()
                })
        } else {
            None
        };

        let events = if opts.include_events {
            self.filter_events_if_restricted(self.events.drain_recent(40))
        } else {
            Vec::new()
        };

        Ok(WorkspaceObserveResult {
            timestamp_ms: now_unix_ms(),
            process_count,
            window_count: entries.len(),
            any_changed,
            new_windows,
            closed_windows,
            causal_summary,
            process_telemetry,
            visual_anomalies,
            windows: entries,
            cursor,
            events,
            contact_sheet,
            diagnostics,
            elapsed_us: elapsed_us(start),
        })
    }

    /// Compound cross-process agentic step:
    /// Executes 1..N actions, waits for event-driven visual/WinEvent settlement across the desktop,
    /// and immediately snapshots ALL tracked processes, returning cross-application causal diffs!
    pub fn step_workspace(&self, req: &WorkspaceStepRequest) -> Result<WorkspaceStepResult> {
        let pre_event_seq = self.events.current_seq();
        let _ = self.capture.poll_change(None, 0);

        let actions = self.execute_actions(&req.actions);
        let (settled, observed_change, _, _) =
            self.wait_until_settled(None, pre_event_seq, &req.settle);

        if self.flight_recorder.is_running() {
            let label = actions
                .first()
                .map(|a| format!("ws_step:{}", a.action))
                .unwrap_or_else(|| "ws_step".into());
            self.flight_recorder
                .record_bookmark_if_running(&self.capture, &self.events, &label);
        }

        let mut observation = self.observe_workspace(&req.workspace)?;
        let workspace_changed = observed_change || observation.any_changed;

        if !req.actions.is_empty() {
            if workspace_changed {
                self.no_op_streak.store(0, Ordering::Relaxed);
                observation.diagnostics.no_op_streak = 0;
            } else {
                let streak = self.no_op_streak.fetch_add(1, Ordering::Relaxed) + 1;
                observation.diagnostics.no_op_streak = streak;
                if streak >= 2 {
                    observation.diagnostics.warnings.push(format!(
                        "WORKSPACE STALL WARNING: {} consecutive steps produced zero changes across all {} tracked windows/processes. Check whether a sibling process holds a state lock, a tooltip/hover or right-click is required, or COM/IPC rejected the action while busy.",
                        streak, observation.window_count
                    ));
                }
            }
        }

        for a in &actions {
            if !a.ok {
                if let Some(note) = &a.note {
                    observation
                        .diagnostics
                        .warnings
                        .push(format!("Action #{} ({}) failed: {}", a.index, a.action, note));
                }
            }
        }

        Ok(WorkspaceStepResult {
            actions,
            settled,
            workspace_changed,
            observation,
        })
    }

    /// Collects matching, guardrail-compliant windows for workspace observation or multi-process watching.
    fn collect_workspace_windows(
        &self,
        pids: &[u32],
        process_names: &[String],
        title_patterns: &[String],
        authorized_only: bool,
        include_offscreen: bool,
    ) -> Vec<WindowInfo> {
        let all_wins = list_windows();
        let has_explicit_filter =
            !pids.is_empty() || !process_names.is_empty() || !title_patterns.is_empty();
        let has_guardrails = self.input.has_explicit_guardrails();
        let gcfg = self.input.get_guardrails();
        let expanded_filter_pids: HashSet<u32> = if !pids.is_empty() {
            if gcfg.include_child_processes {
                self.forensics.expand_descendant_pids(pids)
            } else {
                pids.iter().copied().collect()
            }
        } else {
            HashSet::new()
        };

        let pnames_lower: Vec<String> = process_names
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let titles_lower: Vec<String> = title_patterns
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        let strict_obs = gcfg.restrict_observe_to_authorized && has_guardrails;
        let force_authorized_only = authorized_only || strict_obs;
        let vd_rect = crate::dpi::virtual_desktop_rect();
        let mut matched_wins = Vec::new();
        for w in all_wins {
            if crate::introspect::windows::is_transient_popup_window_hwnd(w.hwnd) {
                continue;
            }
            if !include_offscreen
                && !w.is_minimized
                && !w.rect.is_empty()
                && w.rect.intersect(vd_rect).is_none()
            {
                continue;
            }
            if has_explicit_filter {
                let pid_m = expanded_filter_pids.contains(&w.pid);
                let pn_m = !pnames_lower.is_empty()
                    && pnames_lower
                        .iter()
                        .any(|q| !q.is_empty() && w.process_name.to_ascii_lowercase().contains(q));
                let tt_m = !titles_lower.is_empty()
                    && titles_lower
                        .iter()
                        .any(|q| !q.is_empty() && w.title.to_ascii_lowercase().contains(q));
                if !(pid_m || pn_m || tt_m) {
                    continue;
                }
                if force_authorized_only && has_guardrails {
                    if self
                        .input
                        .enforce_window_authorized(w.hwnd, "watch_workspace")
                        .is_err()
                    {
                        continue;
                    }
                }
                matched_wins.push(w);
            } else if force_authorized_only && has_guardrails {
                if self
                    .input
                    .enforce_window_authorized(w.hwnd, "watch_workspace")
                    .is_ok()
                {
                    matched_wins.push(w);
                }
            } else if matched_wins.len() < 12 {
                matched_wins.push(w);
            }
        }
        matched_wins
    }

    /// Multi-process causal watcher:
    /// Monitors all matching / authorized processes and windows simultaneously for newly spawned
    /// modal dialogs/popups, window closures, title changes, UI message-pump hangs (COM/RPC
    /// deadlocks), or process crashes, optionally stamping the Flight Recorder and capturing a
    /// unified diff `observe_workspace` snapshot on wake!
    pub fn watch_workspace(&self, req: &WorkspaceWatchRequest) -> Result<WorkspaceWatchResult> {
        let total_start = Instant::now();
        let title_needles: Vec<(String, String)> = req
            .wake_on_title_contains
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.clone(), s.to_ascii_lowercase()))
            .collect();

        // Capture baseline window topology and responsiveness before running initial_actions.
        let base_wins = self.collect_workspace_windows(
            &req.pids,
            &req.process_names,
            &req.title_patterns,
            req.authorized_only,
            false,
        );
        let mut known_wins: HashMap<u64, (WindowInfo, bool)> =
            HashMap::with_capacity(base_wins.len());
        let mut tracked_pids: HashSet<u32> = req.pids.iter().copied().collect();
        for w in base_wins {
            tracked_pids.insert(w.pid);
            let resp = !w.is_hung && crate::introspect::windows::is_window_responsive(w.hwnd, 15);
            known_wins.insert(w.hwnd, (w, resp));
        }

        // Prime ProcessForensicsTracker handles BEFORE initial_actions (expanding descendant PIDs
        // when include_child_processes is enabled) so even an instant crash during initial_actions
        // or inside a headless child process is caught with its exact NTSTATUS exit code!
        let gcfg = self.input.get_guardrails();
        if gcfg.include_child_processes && !tracked_pids.is_empty() {
            let root_list: Vec<u32> = tracked_pids.iter().copied().collect();
            for kid in self.forensics.expand_descendant_pids(&root_list) {
                tracked_pids.insert(kid);
            }
        }
        if req.wake_on_process_exit && !tracked_pids.is_empty() {
            let blocked_empty: HashSet<u32> = HashSet::new();
            let pid_list: Vec<u32> = tracked_pids.iter().copied().collect();
            let _ = self.forensics.sample_pids(&pid_list, &blocked_empty);
        }

        let t_act = Instant::now();
        let initial_actions = if req.initial_actions.is_empty() {
            Vec::new()
        } else {
            self.execute_actions(&req.initial_actions)
        };
        let actions_us = elapsed_us(t_act);

        let watch_start = Instant::now();
        let deadline = watch_start + Duration::from_millis(req.max_wait_ms.clamp(100, 300_000));
        let poll_dur = Duration::from_millis(req.poll_interval_ms.clamp(15, 500));
        let idle_dur = req
            .idle_wake_ms
            .map(|ms| Duration::from_millis(ms.clamp(100, 300_000)));
        let mut last_activity = watch_start;
        let mut polls = 0u32;
        let mut all_events: Vec<WorkspaceWatchEvent> = Vec::new();

        while Instant::now() < deadline {
            polls += 1;
            let poll_t0 = Instant::now();
            let mut last_ev_seq = self.events.current_seq();
            let cur_wins = self.collect_workspace_windows(
                &req.pids,
                &req.process_names,
                &req.title_patterns,
                req.authorized_only,
                false,
            );

            let mut cur_map: HashMap<u64, WindowInfo> = HashMap::with_capacity(cur_wins.len());
            let mut events: Vec<WorkspaceWatchEvent> = Vec::new();
            let mut trigger_reason: Option<String> = None;

            for w in cur_wins {
                tracked_pids.insert(w.pid);
                if let Some((prev_w, prev_resp)) = known_wins.get_mut(&w.hwnd) {
                    if prev_w.title != w.title {
                        let old_t = prev_w.title.clone();
                        let new_t = w.title.clone();
                        prev_w.title = new_t.clone();
                        last_activity = Instant::now();
                        events.push(WorkspaceWatchEvent::TitleChanged {
                            hwnd: w.hwnd,
                            pid: w.pid,
                            old_title: old_t,
                            new_title: new_t.clone(),
                        });
                        if trigger_reason.is_none() {
                            let low = new_t.to_ascii_lowercase();
                            if let Some((orig, _)) =
                                title_needles.iter().find(|(_, q)| low.contains(q))
                            {
                                trigger_reason = Some(format!(
                                    "title_match(\"{}\") on 0x{:X}",
                                    orig, w.hwnd
                                ));
                            }
                        }
                    }
                    if req.wake_on_hang && *prev_resp {
                        let now_resp = !w.is_hung
                            && crate::introspect::windows::is_window_responsive(w.hwnd, 15);
                        if !now_resp {
                            *prev_resp = false;
                            last_activity = Instant::now();
                            events.push(WorkspaceWatchEvent::WindowHung {
                                hwnd: w.hwnd,
                                pid: w.pid,
                                process_name: w.process_name.clone(),
                                title: w.title.clone(),
                            });
                            if trigger_reason.is_none() {
                                trigger_reason = Some(format!(
                                    "window_hung 0x{:X} pid={} \"{}\"",
                                    w.hwnd, w.pid, w.title
                                ));
                            }
                        }
                    }
                } else {
                    last_activity = Instant::now();
                    let resp =
                        !w.is_hung && crate::introspect::windows::is_window_responsive(w.hwnd, 15);
                    let low = w.title.to_ascii_lowercase();
                    events.push(WorkspaceWatchEvent::WindowOpened {
                        hwnd: w.hwnd,
                        pid: w.pid,
                        process_name: w.process_name.clone(),
                        title: w.title.clone(),
                        rect: w.rect,
                    });
                    if trigger_reason.is_none() {
                        if let Some((orig, _)) = title_needles.iter().find(|(_, q)| low.contains(q))
                        {
                            trigger_reason = Some(format!(
                                "new_window_title(\"{}\") 0x{:X} \"{}\"",
                                orig, w.hwnd, w.title
                            ));
                        } else if req.wake_on_new_window {
                            trigger_reason = Some(format!(
                                "window_opened 0x{:X} pid={} [{}] \"{}\"",
                                w.hwnd, w.pid, w.process_name, w.title
                            ));
                        }
                    }
                    known_wins.insert(w.hwnd, (w.clone(), resp));
                }
                cur_map.insert(w.hwnd, w);
            }

            let closed_hwnds: Vec<u64> = known_wins
                .keys()
                .copied()
                .filter(|h| !cur_map.contains_key(h))
                .collect();
            for ch in closed_hwnds {
                if let Some((old_w, _)) = known_wins.remove(&ch) {
                    last_activity = Instant::now();
                    events.push(WorkspaceWatchEvent::WindowClosed {
                        hwnd: old_w.hwnd,
                        pid: old_w.pid,
                        process_name: old_w.process_name.clone(),
                        title: old_w.title.clone(),
                    });
                    if trigger_reason.is_none() && req.wake_on_window_close {
                        trigger_reason = Some(format!(
                            "window_closed 0x{:X} pid={} \"{}\"",
                            old_w.hwnd, old_w.pid, old_w.title
                        ));
                    }
                }
            }

            if req.wake_on_process_exit && !tracked_pids.is_empty() {
                let blocked_empty: HashSet<u32> = HashSet::new();
                let pid_list: Vec<u32> = tracked_pids.iter().copied().collect();
                let (telem, _alerts) = self.forensics.sample_pids(&pid_list, &blocked_empty);
                for pt in telem {
                    if !pt.alive {
                        tracked_pids.remove(&pt.pid);
                        last_activity = Instant::now();
                        events.push(WorkspaceWatchEvent::ProcessExited {
                            pid: pt.pid,
                            process_name: pt.process_name.clone(),
                            status: pt.status.clone(),
                        });
                        if trigger_reason.is_none() {
                            trigger_reason = Some(format!(
                                "process_exited pid={} [{}] {}",
                                pt.pid, pt.process_name, pt.status
                            ));
                        }
                    }
                }
            }

            for ev in events {
                if all_events.len() < 64 {
                    all_events.push(ev);
                }
            }

            if let Some(reason) = trigger_reason {
                if req.bookmark_flight_recorder && self.flight_recorder.is_running() {
                    self.flight_recorder.record_bookmark_if_running(
                        &self.capture,
                        &self.events,
                        &format!("ws_watch:{reason}"),
                    );
                }
                let observation = if req.observe_on_wake {
                    self.observe_workspace(&WorkspaceObserveOptions {
                        pids: req.pids.clone(),
                        process_names: req.process_names.clone(),
                        title_patterns: req.title_patterns.clone(),
                        authorized_only: req.authorized_only,
                        ax_format: AxFormat::Diff,
                        ..Default::default()
                    })
                    .ok()
                } else {
                    None
                };
                return Ok(WorkspaceWatchResult {
                    matched: true,
                    idle_timed_out: false,
                    trigger_reason: Some(reason),
                    initial_actions,
                    events: all_events,
                    elapsed_us: elapsed_us(total_start),
                    actions_us,
                    polls,
                    observation,
                });
            }

            if let Some(id) = idle_dur {
                if last_activity.elapsed() >= id {
                    return Ok(WorkspaceWatchResult {
                        matched: false,
                        idle_timed_out: true,
                        trigger_reason: None,
                        initial_actions,
                        events: all_events,
                        elapsed_us: elapsed_us(total_start),
                        actions_us,
                        polls,
                        observation: None,
                    });
                }
            }

            // Event-driven sleep: wake within <=8ms when WinEventHook observes a window create,
            // show, dialog, destroy, or watched-PID event instead of waiting full poll_interval_ms!
            let sleep_until = (poll_t0 + poll_dur).min(deadline);
            while Instant::now() < sleep_until {
                let (ev_hit, next_seq) =
                    self.events.has_workspace_event_since(last_ev_seq, &tracked_pids);
                last_ev_seq = next_seq;
                if ev_hit {
                    break;
                }
                let rem = sleep_until.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                precise_sleep(rem.min(Duration::from_millis(8)));
            }
        }

        Ok(WorkspaceWatchResult {
            matched: false,
            idle_timed_out: false,
            trigger_reason: None,
            initial_actions,
            events: all_events,
            elapsed_us: elapsed_us(total_start),
            actions_us,
            polls,
            observation: None,
        })
    }

    /// Snapshots an embedded composited UIA island (such as Chromium/WebView2 `Chrome_WidgetWin_0`
    /// or `Chrome_RenderWidgetHostHWND`). When a cold Chromium/WebView2 surface wakes its lazy
    /// accessibility tree on the very first UIA request and returns <=2 shell nodes, performs one
    /// short bounded retry (35ms) so callers get the live DOM controls on the very first turn.
    fn snapshot_uia_island(
        &self,
        opts: UiaQueryOptions,
        hard_timeout_ms: u64,
    ) -> Result<AxTreeSnapshot> {
        let first = self.uia.snapshot(opts.clone(), hard_timeout_ms)?;
        if first.nodes.len() <= 2 && !first.truncated && opts.root_hwnd != 0 {
            let cls = crate::introspect::windows::get_window_class(
                windows::Win32::Foundation::HWND(opts.root_hwnd as *mut std::ffi::c_void),
            );
            if is_lazy_composited_island_class(&cls) {
                precise_sleep(Duration::from_millis(35));
                if let Ok(second) = self.uia.snapshot(opts, hard_timeout_ms) {
                    if second.nodes.len() > first.nodes.len() {
                        return Ok(second);
                    }
                }
            }
        }
        Ok(first)
    }
}

fn is_lazy_composited_island_class(cls: &str) -> bool {
    cls.starts_with("Chrome_") || cls.contains("WebView")
}

#[derive(Debug, PartialEq, Eq)]
enum WatchFrameDecision {
    StopReflex { rule_idx: usize, line: String },
    Wake { pattern: String },
    ContinueReflexes(Vec<(usize, String)>),
    None,
}

fn line_matches_rule_needles(line_low: &str, includes: &[String], excludes: &[String]) -> bool {
    !includes.is_empty()
        && includes.iter().any(|n| line_low.contains(n))
        && !excludes.iter().any(|ex| line_low.contains(ex))
}

fn update_reflex_suppressions(
    fresh_low: &[String],
    rules: &[crate::types::WatchReflexRule],
    suppress_compiled: &[(Vec<String>, Vec<String>)],
    suppressed_until: &mut [Option<Option<Instant>>],
    now: Instant,
) {
    for (idx, (sup_needles, unsup_needles)) in suppress_compiled.iter().enumerate() {
        if sup_needles.is_empty() && unsup_needles.is_empty() {
            continue;
        }
        for line_low in fresh_low {
            if !unsup_needles.is_empty() && unsup_needles.iter().any(|n| line_low.contains(n)) {
                suppressed_until[idx] = None;
            }
            if !sup_needles.is_empty() && sup_needles.iter().any(|n| line_low.contains(n)) {
                let until = if rules[idx].suppress_ms > 0 {
                    Some(now + Duration::from_millis(rules[idx].suppress_ms))
                } else {
                    None
                };
                suppressed_until[idx] = Some(until);
            }
        }
    }
}

fn is_reflex_suppressed(state: Option<Option<Instant>>, now: Instant) -> bool {
    match state {
        None => false,
        Some(None) => true,
        Some(Some(deadline)) => now < deadline,
    }
}

/// Evaluate inter-turn backlog lines before the main watch loop starts.
/// Always checks `wake_needles`. When `eval_post_wakes` is true (i.e., `initial_actions` is empty
/// so there is no pre-action vs. post-action boundary to guard), also evaluates
/// `post_wake_urgent_needles` (immediate wake on match #1) and counts `post_wake_needles` into
/// `post_wake_hits` so follow-up watches do not time out waiting for lines that already arrived.
fn evaluate_backlog_wakes(
    backlog: &[String],
    wake_needles: &[(String, String)],
    post_wake_urgent_needles: &[(String, String)],
    post_wake_needles: &[(String, String)],
    post_wake_hits: &mut u32,
    post_wake_target: u32,
    eval_post_wakes: bool,
) -> Option<String> {
    if backlog.is_empty() {
        return None;
    }
    let backlog_low: Vec<String> = backlog.iter().map(|s| s.to_ascii_lowercase()).collect();

    for (orig, needle) in wake_needles {
        if backlog_low.iter().any(|ln| ln.contains(needle.as_str())) {
            return Some(orig.clone());
        }
    }

    if eval_post_wakes {
        for (orig, needle) in post_wake_urgent_needles {
            if backlog_low.iter().any(|ln| ln.contains(needle.as_str())) {
                return Some(orig.clone());
            }
        }
        if !post_wake_needles.is_empty() {
            let target = post_wake_target.max(1);
            for ln in &backlog_low {
                if let Some((orig_pat, _)) = post_wake_needles
                    .iter()
                    .find(|(_, low_pat)| ln.contains(low_pat.as_str()))
                {
                    *post_wake_hits = post_wake_hits.saturating_add(1);
                    if *post_wake_hits >= target {
                        return Some(orig_pat.clone());
                    }
                }
            }
        }
    }

    None
}

/// Extract non-empty lowercase text payloads from `initial_actions` (`UiaSetValue` / `TypeText`)
/// so `post_wake_ignore_echo` can skip terminal echo lines containing the submitted command text.
fn collect_action_echo_needles(actions: &[Action]) -> Vec<String> {
    let mut out = Vec::new();
    for act in actions {
        let raw = match act {
            Action::UiaSetValue { value, .. } => value.as_str(),
            Action::TypeText { text, .. } => text.as_str(),
            _ => continue,
        };
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() {
                out.push(t.to_ascii_lowercase());
            }
        }
    }
    out
}

fn decide_watch_frame(
    fresh: &[String],
    fresh_low: &[String],
    rules: &[crate::types::WatchReflexRule],
    compiled: &[(usize, Vec<String>, Vec<String>)],
    eligible: &[bool],
    wake_needles: &[(String, String)],
    post_wake_urgent_needles: &[(String, String)],
    post_wake_needles: &[(String, String)],
    post_wake_echo_needles: &[String],
    post_wake_hits: &mut u32,
    post_wake_target: u32,
) -> WatchFrameDecision {
    // Priority 1: Stopping reflexes (stop_after == true) always take precedence on a frame.
    for (rule_idx, includes, excludes) in compiled {
        if !eligible[*rule_idx] || !rules[*rule_idx].stop_after {
            continue;
        }
        if let Some((orig, _)) = fresh
            .iter()
            .zip(fresh_low.iter())
            .find(|(_, low)| line_matches_rule_needles(low, includes, excludes))
        {
            return WatchFrameDecision::StopReflex {
                rule_idx: *rule_idx,
                line: orig.clone(),
            };
        }
    }

    // Priority 2: Urgent wake patterns win over continuous maintenance reflexes on the same frame.
    for (orig_pat, low_pat) in wake_needles {
        if fresh_low.iter().any(|ln| ln.contains(low_pat)) {
            return WatchFrameDecision::Wake {
                pattern: orig_pat.clone(),
            };
        }
    }

    // Priority 2a: Post-action immediate (uncounted) wake patterns (wakes on match #1,
    // never evaluated on stale pre-action backlog when initial_actions is non-empty).
    for (orig_pat, low_pat) in post_wake_urgent_needles {
        if fresh_low.iter().any(|ln| ln.contains(low_pat)) {
            return WatchFrameDecision::Wake {
                pattern: orig_pat.clone(),
            };
        }
    }

    // Priority 2b: Post-action counted wake patterns (counts each matching newly appeared line
    // until target is met, optionally skipping echoed initial-action lines).
    if !post_wake_needles.is_empty() {
        let target = post_wake_target.max(1);
        for ln in fresh_low {
            if !post_wake_echo_needles.is_empty()
                && post_wake_echo_needles
                    .iter()
                    .any(|echo| ln.contains(echo.as_str()))
            {
                continue;
            }
            if let Some((orig_pat, _)) = post_wake_needles
                .iter()
                .find(|(_, low_pat)| ln.contains(low_pat))
            {
                *post_wake_hits = post_wake_hits.saturating_add(1);
                if *post_wake_hits >= target {
                    return WatchFrameDecision::Wake {
                        pattern: orig_pat.clone(),
                    };
                }
            }
        }
    }

    // Priority 3: Non-stopping continuous maintenance reflexes.
    let mut hits = Vec::new();
    for (rule_idx, includes, excludes) in compiled {
        if !eligible[*rule_idx] || rules[*rule_idx].stop_after {
            continue;
        }
        if let Some((orig, _)) = fresh
            .iter()
            .zip(fresh_low.iter())
            .find(|(_, low)| line_matches_rule_needles(low, includes, excludes))
        {
            hits.push((*rule_idx, orig.clone()));
        }
    }
    if hits.is_empty() {
        WatchFrameDecision::None
    } else {
        WatchFrameDecision::ContinueReflexes(hits)
    }
}

/// Extracts concise, high-signal semantic deltas between two snapshots of the same window
/// (matching controls by stable `(control_type, automation_id, class_name)` identity rather than `@eN`).
fn summarize_node_deltas(prev: &AxTreeSnapshot, cur: &AxTreeSnapshot, out: &mut Vec<String>) {
    let key_of = |n: &AxNode, idx: usize| -> String {
        if !n.automation_id.is_empty() {
            format!("{}:#{}", n.control_type, n.automation_id)
        } else if !n.name.is_empty() && n.control_type != "Text" {
            format!("{}:\"{}\"", n.control_type, n.name)
        } else {
            format!("{}:{}@{}", n.control_type, n.class_name, idx)
        }
    };

    let mut prev_by_key: HashMap<String, &AxNode> = HashMap::with_capacity(prev.nodes.len());
    for (i, n) in prev.nodes.iter().enumerate().skip(1) {
        prev_by_key.insert(key_of(n, i), n);
    }

    let mut cur_keys: HashSet<String> = HashSet::with_capacity(cur.nodes.len());
    for (i, n) in cur.nodes.iter().enumerate().skip(1) {
        let k = key_of(n, i);
        cur_keys.insert(k.clone());
        if out.len() >= 10 {
            continue;
        }
        match prev_by_key.get(&k) {
            None => {
                let tag = n.ref_id.as_deref().unwrap_or("");
                out.push(format!("+ {} {} \"{}\"", tag, n.control_type, n.name));
            }
            Some(pn) => {
                let tag = n.ref_id.as_deref().unwrap_or("");
                if pn.name != n.name {
                    out.push(format!("~ {} {} \"{}\" -> \"{}\"", tag, n.control_type, pn.name, n.name));
                }
                if pn.value != n.value {
                    out.push(format!("~ {} {} val {:?} -> {:?}", tag, n.control_type, pn.value, n.value));
                }
                if pn.is_enabled != n.is_enabled {
                    out.push(format!(
                        "~ {} {} \"{}\" {}",
                        tag,
                        n.control_type,
                        n.name,
                        if n.is_enabled { "ENABLED" } else { "DISABLED" }
                    ));
                }
                if pn.toggle_state != n.toggle_state {
                    out.push(format!(
                        "~ {} {} \"{}\" toggle {:?} -> {:?}",
                        tag, n.control_type, n.name, pn.toggle_state, n.toggle_state
                    ));
                }
                if pn.is_selected != n.is_selected && n.is_selected == Some(true) {
                    out.push(format!("~ {} {} \"{}\" *SELECTED*", tag, n.control_type, n.name));
                }
            }
        }
    }

    for (i, pn) in prev.nodes.iter().enumerate().skip(1) {
        if out.len() >= 10 {
            break;
        }
        let k = key_of(pn, i);
        if !cur_keys.contains(&k) {
            out.push(format!("- {} \"{}\"", pn.control_type, pn.name));
        }
    }
}

fn merge_notes(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => Some(format!("{x}; {y}")),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn split_uia_value_lines(raw: &str) -> Vec<String> {
    raw.split('\n')
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Exact rolling-buffer line diff for deterministic text sources (such as UIA `ValuePattern`),
/// where there is zero OCR glyph jitter.
///
/// Handles:
/// 1. Pure append and rolling-window scroll-off via longest exact suffix-to-prefix overlap.
/// 2. In-place extension of the previous final line (for example, a console/terminal prompt
///    line receiving a response on the same line without a preceding newline).
/// 3. Repeated identical lines (never dropped by set subtraction).
fn extract_exact_text_diff_lines(prev: &[String], cur: &[String]) -> Vec<String> {
    if cur.is_empty() {
        return Vec::new();
    }
    if prev.is_empty() {
        return cur.to_vec();
    }
    if prev == cur {
        return Vec::new();
    }

    let max_overlap = prev.len().min(cur.len());
    for overlap in (1..=max_overlap).rev() {
        let prev_start = prev.len() - overlap;
        if prev[prev_start..] == cur[..overlap] {
            return cur[overlap..].to_vec();
        }
        // Check if `prev`'s final line was extended in place (e.g. prompt + appended output).
        let prev_last = &prev[prev.len() - 1];
        let cur_cand = &cur[overlap - 1];
        if (overlap >= 2 || prev.len() == 1 || prev_last.len() >= 8)
            && prev[prev_start..prev.len() - 1] == cur[..overlap - 1]
            && cur_cand.len() > prev_last.len()
            && cur_cand.starts_with(prev_last.as_str())
        {
            return cur[overlap - 1..].to_vec();
        }
    }

    cur.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_text_diff_handles_append_scroll_duplicates_and_inplace_prompt_extension() {
        let s = |xs: &[&str]| -> Vec<String> { xs.iter().map(|x| (*x).to_string()).collect() };

        // 1. Unchanged buffer
        let base = s(&["line 1", "line 2", "prompt>"]);
        assert!(extract_exact_text_diff_lines(&base, &base).is_empty());

        // 2. Pure append including repeated identical lines
        let next = s(&["line 1", "line 2", "prompt>", "alert!", "alert!", "prompt>"]);
        assert_eq!(
            extract_exact_text_diff_lines(&base, &next),
            s(&["alert!", "alert!", "prompt>"])
        );

        // 3. Rolling buffer scroll-off
        let rolled = s(&["line 2", "prompt>", "alert!", "line 4"]);
        assert_eq!(
            extract_exact_text_diff_lines(&base, &rolled),
            s(&["alert!", "line 4"])
        );

        // 4. In-place extension of the previous final prompt line (the exact bug fuzzy OCR diff had)
        let prompt_ext = s(&[
            "line 2",
            "prompt> Shopkeeper tells you 'I have no need of that.'",
            "prompt>",
        ]);
        assert_eq!(
            extract_exact_text_diff_lines(&base, &prompt_ext),
            s(&[
                "prompt> Shopkeeper tells you 'I have no need of that.'",
                "prompt>",
            ])
        );

        // 5. Complete buffer replacement / overflow beyond window capacity
        let wiped = s(&["fresh 1", "fresh 2"]);
        assert_eq!(extract_exact_text_diff_lines(&base, &wiped), wiped);
    }

    #[test]
    fn identifies_lazy_composited_island_window_classes() {
        assert!(is_lazy_composited_island_class("Chrome_WidgetWin_0"));
        assert!(is_lazy_composited_island_class("Chrome_RenderWidgetHostHWND"));
        assert!(is_lazy_composited_island_class("WebView2Host"));
        assert!(!is_lazy_composited_island_class("Button"));
        assert!(!is_lazy_composited_island_class("Edit"));
        assert!(!is_lazy_composited_island_class("ToolbarWindow32"));
    }

    #[test]
    fn watch_frame_precedence_prefers_stopping_and_wake_over_continue_rules() {
        use crate::types::WatchReflexRule;
        let rules = vec![
            WatchReflexRule {
                name: "keepalive".into(),
                match_contains: vec!["ready for next".into()],
                stop_after: false,
                ..Default::default()
            },
            WatchReflexRule {
                name: "finish".into(),
                match_contains: vec!["completed".into()],
                exclude_contains: vec!["0 completed".into()],
                stop_after: true,
                ..Default::default()
            },
        ];
        let compiled = vec![
            (0usize, vec!["ready for next".into()], vec![]),
            (1usize, vec!["completed".into()], vec!["0 completed".into()]),
        ];
        let eligible = vec![true, true];
        let wakes = vec![("Build FAILED".to_string(), "build failed".to_string())];

        // Same frame contains BOTH continuous rule ("ready for next") AND stopping rule ("completed"):
        // stopping rule MUST win without firing the obsolete continuous rule!
        let f1 = vec![
            "Step ready for next pass".to_string(),
            "Job completed successfully".to_string(),
        ];
        let f1_low: Vec<String> = f1.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut post_hits = 0u32;
        assert_eq!(
            decide_watch_frame(
                &f1,
                &f1_low,
                &rules,
                &compiled,
                &eligible,
                &wakes,
                &[],
                &[],
                &[],
                &mut post_hits,
                1,
            ),
            WatchFrameDecision::StopReflex {
                rule_idx: 1,
                line: "Job completed successfully".into(),
            }
        );

        // Same frame contains BOTH continuous rule AND wake pattern ("Build FAILED"):
        // wake pattern MUST win without firing the obsolete continuous rule!
        let f2 = vec![
            "Step ready for next pass".to_string(),
            "Build FAILED: exit code 1".to_string(),
        ];
        let f2_low: Vec<String> = f2.iter().map(|s| s.to_ascii_lowercase()).collect();
        assert_eq!(
            decide_watch_frame(
                &f2,
                &f2_low,
                &rules,
                &compiled,
                &eligible,
                &wakes,
                &[],
                &[],
                &[],
                &mut post_hits,
                1,
            ),
            WatchFrameDecision::Wake {
                pattern: "Build FAILED".into(),
            }
        );

        // Excluded line ("0 completed") must NOT trigger stopping rule; continuous rule fires cleanly.
        let f3 = vec![
            "Status: 0 completed so far".to_string(),
            "Step ready for next pass".to_string(),
        ];
        let f3_low: Vec<String> = f3.iter().map(|s| s.to_ascii_lowercase()).collect();
        assert_eq!(
            decide_watch_frame(
                &f3,
                &f3_low,
                &rules,
                &compiled,
                &eligible,
                &wakes,
                &[],
                &[],
                &[],
                &mut post_hits,
                1,
            ),
            WatchFrameDecision::ContinueReflexes(vec![(0, "Step ready for next pass".into())])
        );
    }

    #[test]
    fn post_wake_count_waits_for_n_matches_while_urgent_wake_preempts() {
        let post_wakes = vec![("Prompt>".to_string(), "prompt>".to_string())];
        let post_urgent = vec![("BLOCKED:".to_string(), "blocked:".to_string())];
        let urgent_wakes = vec![("ALERT".to_string(), "alert".to_string())];
        let echo_needles = collect_action_echo_needles(&[Action::UiaSetValue {
            ref_id: "Input".into(),
            value: "run batch\n".into(),
        }]);
        let mut hits = 0u32;

        // Frame 1 has an echoed command line + 2 real post-wake matches; target is 3 -> echo is
        // ignored so hits == 2 and it does not wake early.
        let f1 = vec![
            "Prompt> run batch".to_string(),
            "Prompt> step 1".to_string(),
            "Prompt> step 2".to_string(),
        ];
        let f1_low: Vec<String> = f1.iter().map(|s| s.to_ascii_lowercase()).collect();
        assert_eq!(
            decide_watch_frame(
                &f1,
                &f1_low,
                &[],
                &[],
                &[],
                &urgent_wakes,
                &post_urgent,
                &post_wakes,
                &echo_needles,
                &mut hits,
                3,
            ),
            WatchFrameDecision::None
        );
        assert_eq!(hits, 2);

        // Frame 2 has the 3rd post-wake match -> wakes!
        let f2 = vec!["Prompt> step 3".to_string()];
        let f2_low: Vec<String> = f2.iter().map(|s| s.to_ascii_lowercase()).collect();
        assert_eq!(
            decide_watch_frame(
                &f2,
                &f2_low,
                &[],
                &[],
                &[],
                &urgent_wakes,
                &post_urgent,
                &post_wakes,
                &echo_needles,
                &mut hits,
                3,
            ),
            WatchFrameDecision::Wake {
                pattern: "Prompt>".into(),
            }
        );
        assert_eq!(hits, 3);

        // Urgent wake preempts immediately even when post_wake count is not yet satisfied.
        let mut hits2 = 0u32;
        let f3 = vec!["ALERT: urgent event".to_string()];
        let f3_low: Vec<String> = f3.iter().map(|s| s.to_ascii_lowercase()).collect();
        assert_eq!(
            decide_watch_frame(
                &f3,
                &f3_low,
                &[],
                &[],
                &[],
                &urgent_wakes,
                &post_urgent,
                &post_wakes,
                &echo_needles,
                &mut hits2,
                4,
            ),
            WatchFrameDecision::Wake {
                pattern: "ALERT".into(),
            }
        );
        assert_eq!(hits2, 0);

        // Post-action urgent wake preempts immediately on match #1 even when target > 1.
        let f4 = vec!["BLOCKED: cannot proceed".to_string()];
        let f4_low: Vec<String> = f4.iter().map(|s| s.to_ascii_lowercase()).collect();
        assert_eq!(
            decide_watch_frame(
                &f4,
                &f4_low,
                &[],
                &[],
                &[],
                &urgent_wakes,
                &post_urgent,
                &post_wakes,
                &echo_needles,
                &mut hits2,
                4,
            ),
            WatchFrameDecision::Wake {
                pattern: "BLOCKED:".into(),
            }
        );
        assert_eq!(hits2, 0);
    }

    #[test]
    fn backlog_wakes_respect_initial_actions_boundary() {
        let wake = vec![("URGENT".to_string(), "urgent".to_string())];
        let post_urgent = vec![("BLOCKED:".to_string(), "blocked:".to_string())];
        let post_counted = vec![("Prompt>".to_string(), "prompt>".to_string())];
        let backlog = vec![
            "Prompt> step 1".to_string(),
            "BLOCKED: stale error".to_string(),
            "Prompt> step 2".to_string(),
        ];

        // When initial_actions is non-empty (eval_post_wakes = false), post-wake patterns must NOT
        // fire on stale backlog and post_wake_hits must remain 0.
        let mut hits = 0u32;
        assert_eq!(
            evaluate_backlog_wakes(&backlog, &wake, &post_urgent, &post_counted, &mut hits, 2, false),
            None
        );
        assert_eq!(hits, 0);

        // When initial_actions is empty (eval_post_wakes = true), post_wake_urgent fires immediately.
        assert_eq!(
            evaluate_backlog_wakes(&backlog, &wake, &post_urgent, &post_counted, &mut hits, 2, true),
            Some("BLOCKED:".to_string())
        );

        // When initial_actions is empty and no urgent pattern matches, counted post_wake accumulates
        // backlog hits and wakes once target is reached.
        let backlog_prompts = vec!["Prompt> a".to_string(), "Prompt> b".to_string()];
        let mut hits2 = 0u32;
        assert_eq!(
            evaluate_backlog_wakes(&backlog_prompts, &wake, &post_urgent, &post_counted, &mut hits2, 3, true),
            None
        );
        assert_eq!(hits2, 2);

        let mut hits3 = 0u32;
        assert_eq!(
            evaluate_backlog_wakes(&backlog_prompts, &wake, &post_urgent, &post_counted, &mut hits3, 2, true),
            Some("Prompt>".to_string())
        );
        assert_eq!(hits3, 2);
    }

    #[test]
    fn stateful_reflex_suppression_supports_timed_and_event_unsuppress() {
        let rules = vec![
            crate::types::WatchReflexRule {
                name: "timed_rule".into(),
                match_contains: vec!["ready".into()],
                suppress_on_contains: vec!["rate limited".into()],
                suppress_ms: 5000,
                unsuppress_on_contains: vec!["limit cleared".into()],
                ..Default::default()
            },
            crate::types::WatchReflexRule {
                name: "latch_rule".into(),
                match_contains: vec!["ready".into()],
                suppress_on_contains: vec!["paused".into()],
                suppress_ms: 0,
                unsuppress_on_contains: vec!["resumed".into()],
                ..Default::default()
            },
        ];
        let compiled: Vec<(Vec<String>, Vec<String>)> = rules
            .iter()
            .map(|r| (r.suppress_on_contains.clone(), r.unsuppress_on_contains.clone()))
            .collect();
        let mut state = vec![None; rules.len()];
        let t0 = Instant::now();

        assert!(!is_reflex_suppressed(state[0], t0));
        assert!(!is_reflex_suppressed(state[1], t0));

        update_reflex_suppressions(
            &["server: rate limited".into(), "worker paused".into()],
            &rules,
            &compiled,
            &mut state,
            t0,
        );
        assert!(is_reflex_suppressed(state[0], t0 + Duration::from_millis(1000)));
        assert!(!is_reflex_suppressed(state[0], t0 + Duration::from_millis(5001)));
        assert!(is_reflex_suppressed(state[1], t0 + Duration::from_secs(3600)));

        // Early unsuppress clears both timed and latched suppressions immediately.
        update_reflex_suppressions(
            &["limit cleared".into(), "worker resumed".into()],
            &rules,
            &compiled,
            &mut state,
            t0 + Duration::from_millis(500),
        );
        assert!(!is_reflex_suppressed(state[0], t0 + Duration::from_millis(500)));
        assert!(!is_reflex_suppressed(state[1], t0 + Duration::from_millis(500)));
    }
}
