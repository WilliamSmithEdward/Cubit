use crate::capture::encode::encode_frame;
use crate::capture::overlay::{draw_grid_overlay, draw_som_overlay};
use crate::engine::CubitEngine;
use crate::introspect::ocr::recognize_frame;
use crate::introspect::uia::UiaQueryOptions;
use crate::test_target::TestTargetWindow;
use crate::types::{
    Action, ActionTarget, AxFormat, GuardrailsConfig, ImageFormat, ObserveOptions, ObserveTarget,
    OverlayMode, Rect, SettleOptions, StepRequest, elapsed_us,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStats {
    pub name: String,
    pub iterations: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub capture_backend: String,
    pub primary_monitor_rect: Rect,
    pub metrics: Vec<LatencyStats>,
}

fn summarize(name: &str, mut samples_us: Vec<u64>, detail: String) -> LatencyStats {
    if samples_us.is_empty() {
        return LatencyStats {
            name: name.to_string(),
            iterations: 0,
            min_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
            detail,
        };
    }
    samples_us.sort_unstable();
    let n = samples_us.len();
    let to_ms = |u: u64| (u as f64 / 1000.0 * 1000.0).round() / 1000.0;
    let p50 = samples_us[n / 2];
    let p95 = samples_us[((n as f64 * 0.95).ceil() as usize).saturating_sub(1).min(n - 1)];
    LatencyStats {
        name: name.to_string(),
        iterations: n,
        min_ms: to_ms(samples_us[0]),
        p50_ms: to_ms(p50),
        p95_ms: to_ms(p95),
        max_ms: to_ms(samples_us[n - 1]),
        detail,
    }
}

/// Runs a live microsecond benchmark suite on the current hardware & desktop session.
pub fn run_benchmark(
    engine: &CubitEngine,
    iterations: usize,
    closed_loop: bool,
) -> Result<BenchmarkReport> {
    let monitors = engine.list_monitors();
    let primary_rect = monitors
        .first()
        .map(|m| m.rect)
        .unwrap_or_else(|| Rect::new(0, 0, 1920, 1080));
    let roi_rect = Rect::new(
        primary_rect.x,
        primary_rect.y,
        primary_rect.width.min(1280),
        primary_rect.height.min(720),
    );

    let mut metrics = Vec::new();

    // Warm up capture once
    let _ = engine.capture.capture_rect(roi_rect);

    // 1. Zero-CPU-copy DXGI metadata poll
    {
        let mut samples = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t0 = Instant::now();
            let _ = engine.capture.poll_change(Some(roi_rect), 0);
            samples.push(elapsed_us(t0));
        }
        metrics.push(summarize(
            "poll_change(0ms)",
            samples,
            format!("backend={}", engine.capture.backend_name()),
        ));
    }

    // 2. Single-pixel probe (1x1 ROI)
    {
        let mut samples = Vec::with_capacity(iterations);
        let center = roi_rect.center();
        for _ in 0..iterations {
            let t0 = Instant::now();
            let _ = engine.probe_pixel(center.x, center.y)?;
            samples.push(elapsed_us(t0));
        }
        metrics.push(summarize("probe_pixel(1x1)", samples, "1x1 ROI readback".into()));
    }

    // 3. ROI screen capture (1280x720)
    let mut sample_frame = None;
    {
        let mut samples = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t0 = Instant::now();
            let f = engine.capture.capture_rect(roi_rect)?;
            samples.push(elapsed_us(t0));
            sample_frame = Some(f);
        }
        metrics.push(summarize(
            "capture_rect(1280x720)",
            samples,
            format!(
                "backend={} {}x{}",
                engine.capture.backend_name(),
                roi_rect.width,
                roi_rect.height
            ),
        ));
    }

    // 4. Full primary monitor capture
    {
        let mut samples = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t0 = Instant::now();
            let _ = engine.capture.capture_rect(primary_rect)?;
            samples.push(elapsed_us(t0));
        }
        metrics.push(summarize(
            "capture_rect(full_primary)",
            samples,
            format!("{}x{}", primary_rect.width, primary_rect.height),
        ));
    }

    // 5. Fast JPEG & PNG encode on 1280x720
    if let Some(frame) = &sample_frame {
        let mut jpeg_samples = Vec::with_capacity(iterations);
        let mut jpeg_kb = 0.0;
        for _ in 0..iterations {
            let t0 = Instant::now();
            let enc = encode_frame(frame, ImageFormat::Jpeg, 78, 1280)?;
            jpeg_samples.push(elapsed_us(t0));
            jpeg_kb = enc.byte_len as f64 / 1024.0;
        }
        metrics.push(summarize(
            "encode_jpeg(q78,1280)",
            jpeg_samples,
            format!("{:.1} KB BGRA direct", jpeg_kb),
        ));

        let mut png_samples = Vec::with_capacity(iterations.min(8));
        let mut png_kb = 0.0;
        for _ in 0..iterations.min(8) {
            let t0 = Instant::now();
            let enc = encode_frame(frame, ImageFormat::Png, 78, 1280)?;
            png_samples.push(elapsed_us(t0));
            png_kb = enc.byte_len as f64 / 1024.0;
        }
        metrics.push(summarize(
            "encode_png(fast,1280)",
            png_samples,
            format!("{:.1} KB lossless", png_kb),
        ));

        // 6. Overlay drawing
        let mut ov_samples = Vec::with_capacity(iterations);
        let mut scratch = frame.bgra.clone();
        for _ in 0..iterations {
            let t0 = Instant::now();
            draw_grid_overlay(&mut scratch, frame.width, frame.height, frame.rect);
            draw_som_overlay(&mut scratch, frame.width, frame.height, frame.rect, &[]);
            ov_samples.push(elapsed_us(t0));
        }
        metrics.push(summarize("overlay_draw(grid+som)", ov_samples, "in-place BGRA".into()));
    }

    // 7. Cached MTA UIA tree extraction on foreground window
    {
        let fg_hwnd = crate::introspect::windows::get_foreground_window()
            .map(|w| w.hwnd)
            .unwrap_or(0);
        let mut samples = Vec::with_capacity(iterations.min(10));
        let mut last_nodes = 0usize;
        for _ in 0..iterations.min(10) {
            let t0 = Instant::now();
            if let Ok(snap) = engine.uia.snapshot(
                UiaQueryOptions {
                    root_hwnd: fg_hwnd,
                    max_depth: 8,
                    max_nodes: 250,
                    budget_ms: 80,
                    include_offscreen: false,
                    start_ref_index: 1,
                    merge_generation: false,
                },
                500,
            ) {
                samples.push(elapsed_us(t0));
                last_nodes = snap.nodes.len();
            }
        }
        metrics.push(summarize(
            "uia_cached_tree(fg)",
            samples,
            format!("{} nodes cached", last_nodes),
        ));
    }

    // 8. Native WinRT OCR on 1280x720 crop
    if let Some(frame) = &sample_frame {
        let mut samples = Vec::with_capacity(iterations.min(5));
        let mut words = 0usize;
        for _ in 0..iterations.min(5) {
            let t0 = Instant::now();
            if let Ok(ocr) = recognize_frame(frame) {
                samples.push(elapsed_us(t0));
                words = ocr.lines.iter().map(|l| l.words.len()).sum();
            }
        }
        if !samples.is_empty() {
            metrics.push(summarize(
                "winrt_ocr(1280x720)",
                samples,
                format!("{} words recognized", words),
            ));
        }
    }

    // 9. Full parallel `observe` (capture + UIA + SoM + JPEG)
    {
        let opts = ObserveOptions {
            target: ObserveTarget::Foreground,
            include_image: true,
            image_format: ImageFormat::Jpeg,
            jpeg_quality: 78,
            max_width: 1280,
            overlay: OverlayMode::Som,
            include_uia: true,
            ax_format: AxFormat::Diff,
            auto_ocr_fallback: false,
            ..Default::default()
        };
        let _ = engine.observe(&opts);
        let mut samples = Vec::with_capacity(iterations.min(10));
        for _ in 0..iterations.min(10) {
            let t0 = Instant::now();
            let _ = engine.observe(&opts)?;
            samples.push(elapsed_us(t0));
        }
        metrics.push(summarize(
            "observe(parallel:cap+uia+som+jpg)",
            samples,
            "full multi-modal turn".into(),
        ));
    }

    // 10. Optional live closed-loop end-to-end test against native Win32 test window!
    if closed_loop {
        let saved_cursor = crate::introspect::windows::get_cursor_state().pos;
        let target_win = TestTargetWindow::spawn_topmost()?;
        std::thread::sleep(Duration::from_millis(120));
        let prev_guardrails = engine.get_guardrails();
        engine.set_guardrails(GuardrailsConfig {
            require_authorization: true,
            authorized_pids: vec![std::process::id()],
            allowed_hwnd: Some(target_win.hwnd),
            restore_cursor: false,
            ..Default::default()
        });

        // Initial observe to grab @eN ref for "Increment Counter" button
        let init_obs = engine.observe(&ObserveOptions {
            target: ObserveTarget::WindowHwnd {
                hwnd: target_win.hwnd,
            },
            include_image: true,
            include_uia: true,
            ax_format: AxFormat::Json,
            auto_ocr_fallback: false,
            ..Default::default()
        })?;

        let btn_node = init_obs.ax_tree.as_ref().and_then(|t| {
            t.nodes
                .iter()
                .find(|n| n.name.contains("Increment Counter") && n.ref_id.is_some())
                .cloned()
        });

        if let Some(btn) = btn_node {
            let mut loop_samples = Vec::new();
            let mut first_chg_samples = Vec::new();
            let mut failed_notes = Vec::new();
            let runs = iterations.min(8);
            let center = btn.rect.center();

            for i in 0..runs {
                // Alternate ±12px inside the button so 15+ clicks/sec don't trigger Windows's
                // 500ms double-click threshold (SM_CXDOUBLECLK=4px) on the Win32 BUTTON control.
                let offset = if i % 2 == 0 { -12 } else { 12 };
                let req = StepRequest {
                    actions: vec![Action::Click {
                        target: ActionTarget::Point {
                            x: center.x + offset,
                            y: center.y,
                        },
                        button: Default::default(),
                        clicks: 1,
                        duration_ms: 0,
                    }],
                    settle: SettleOptions {
                        enabled: true,
                        first_change_timeout_ms: 150,
                        quiet_ms: 25,
                        max_wait_ms: 250,
                        ..Default::default()
                    },
                    observe: ObserveOptions {
                        target: ObserveTarget::WindowHwnd {
                            hwnd: target_win.hwnd,
                        },
                        include_image: true,
                        image_format: ImageFormat::Jpeg,
                        jpeg_quality: 75,
                        max_width: 800,
                        overlay: OverlayMode::Som,
                        include_uia: true,
                        ax_format: AxFormat::Diff,
                        auto_ocr_fallback: false,
                        ..Default::default()
                    },
                };
                let t0 = Instant::now();
                let res = engine.step(&req)?;
                loop_samples.push(elapsed_us(t0));
                if let Some(a) = res.actions.first() {
                    if !a.ok {
                        if let Some(n) = &a.note {
                            failed_notes.push(n.clone());
                        }
                    }
                }
                if let Some(fc) = res.observation.timing.first_change_us {
                    first_chg_samples.push(fc);
                }
            }

            let verified_clicks = target_win.clicks();
            let fail_suffix = if failed_notes.is_empty() {
                String::new()
            } else {
                format!(" | err={}", failed_notes[0])
            };
            if !first_chg_samples.is_empty() {
                metrics.push(summarize(
                    "closed_loop:first_visual_reaction",
                    first_chg_samples,
                    format!(
                        "SendInput -> WndProc -> DWM -> DXGI dirty ({verified_clicks}/{runs} clicks verified){fail_suffix}"
                    ),
                ));
            }
            metrics.push(summarize(
                "closed_loop:full_step(act+settle+obs)",
                loop_samples,
                format!("verified clicks={verified_clicks}/{runs}{fail_suffix}"),
            ));
        }

        engine.set_guardrails(prev_guardrails);
        let _ = engine.input.move_mouse(saved_cursor, 0);
        target_win.close();
    }

    Ok(BenchmarkReport {
        capture_backend: engine.capture.backend_name().to_string(),
        primary_monitor_rect: primary_rect,
        metrics,
    })
}
