use cubit::CubitEngine;
use cubit::capture::encode::{
    RawFrame, compose_contact_sheet, diff_frames_bbox, encode_frame, fast_frame_hash,
    resize_bgra_bilinear,
};
use cubit::capture::overlay::{draw_grid_overlay, draw_som_overlay};
use cubit::introspect::uia::{format_ax_compact, format_ax_diff};
use cubit::ipc::pipe_client::PipeClient;
use cubit::ipc::pipe_server::run_pipe_server;
use cubit::script::{ScriptCondition, ScriptRequest, ScriptStep};
use cubit::test_target::TestTargetWindow;
use cubit::types::{
    Action, ActionTarget, AxFormat, AxNode, AxTreeSnapshot, BurstCaptureOptions, ElementSelector,
    GuardrailsConfig, ImageFormat, ObserveOptions, ObserveTarget, OverlayMode, Point, Rect,
    SettleOptions, StepRequest, WaitCondition,
};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn synthetic_frame(w: u32, h: u32, fill: [u8; 4]) -> RawFrame {
    let mut bgra = vec![0u8; (w * h * 4) as usize];
    for px in bgra.chunks_exact_mut(4) {
        px.copy_from_slice(&fill);
    }
    RawFrame {
        rect: Rect::new(100, 100, w as i32, h as i32),
        width: w,
        height: h,
        bgra,
        seq: 1,
        dirty_rects: Vec::new(),
        backend: "synthetic",
    }
}

#[test]
fn frame_encode_diff_overlay_and_contact_sheet() {
    let f1 = synthetic_frame(320, 200, [40, 40, 40, 255]);
    let mut f2 = f1.clone();
    // Paint a small 40x30 changed square inside f2.
    for y in 50..80 {
        for x in 60..100 {
            let idx = (y * 320 + x) * 4;
            f2.bgra[idx] = 20;
            f2.bgra[idx + 1] = 200;
            f2.bgra[idx + 2] = 240;
        }
    }

    assert_ne!(fast_frame_hash(&f1.bgra), fast_frame_hash(&f2.bgra));
    let (bbox, ratio) = diff_frames_bbox(&f1, &f2, 5);
    assert!(ratio > 0.01);
    let bbox = bbox.expect("expected diff bbox");
    assert_eq!(bbox, Rect::new(160, 150, 40, 30));

    // Crop & downscale
    let cropped = f2.crop(Rect::new(150, 140, 60, 50)).expect("crop");
    assert_eq!(cropped.width, 60);
    assert_eq!(cropped.height, 50);

    let scaled = resize_bgra_bilinear(&f2.bgra, 320, 200, 160, 100);
    assert_eq!(scaled.len(), 160 * 100 * 4);

    // Overlays
    let node = AxNode {
        ref_id: Some("@e1".into()),
        control_type: "Button".into(),
        name: "Click Me".into(),
        automation_id: "btn1".into(),
        class_name: "Button".into(),
        rect: Rect::new(160, 150, 40, 30),
        depth: 1,
        is_enabled: true,
        is_offscreen: false,
        has_focus: false,
        is_focusable: true,
        value: None,
        toggle_state: None,
        is_selected: None,
        expand_state: None,
        patterns: vec!["invoke".into()],
        hwnd: 0,
        pid: 0,
    };
    draw_grid_overlay(&mut f2.bgra, f2.width, f2.height, f2.rect);
    draw_som_overlay(&mut f2.bgra, f2.width, f2.height, f2.rect, &[node]);

    // Encode both JPEG and lossless PNG
    let jpg = encode_frame(&f2, ImageFormat::Jpeg, 80, 160).expect("jpeg encode");
    assert_eq!(jpg.width, 160);
    assert_eq!(jpg.height, 100);
    assert!(jpg.byte_len > 200);

    let png = encode_frame(&f2, ImageFormat::Png, 80, 0).expect("png encode");
    assert_eq!(png.width, 320);
    assert_eq!(png.height, 200);
    assert!(png.byte_len > 200);

    // Contact sheet packing
    let sheet = compose_contact_sheet(
        &[
            (f1, "#1 +0MS".into()),
            (f2, "#2 +33MS".into()),
        ],
        2,
        640,
    )
    .expect("contact sheet");
    assert!(sheet.width > 200 && sheet.height > 80);
}

#[test]
fn ax_compact_and_diff_formatting() {
    let base_node = AxNode {
        ref_id: Some("@e1".into()),
        control_type: "Button".into(),
        name: "Submit".into(),
        automation_id: "btnSubmit".into(),
        class_name: "Button".into(),
        rect: Rect::new(10, 20, 100, 30),
        depth: 1,
        is_enabled: true,
        is_offscreen: false,
        has_focus: false,
        is_focusable: true,
        value: None,
        toggle_state: None,
        is_selected: None,
        expand_state: None,
        patterns: vec!["invoke".into()],
        hwnd: 42,
        pid: 100,
    };
    let s1 = AxTreeSnapshot {
        generation: 1,
        root_hwnd: 42,
        root_title: "Demo".into(),
        nodes: vec![base_node.clone()],
        total_visited: 1,
        truncated: false,
        elapsed_us: 1500,
    };
    let compact = format_ax_compact(&s1);
    assert!(compact.contains("@e1 Button \"Submit\""));

    let mut changed_node = base_node;
    changed_node.has_focus = true;
    let s2 = AxTreeSnapshot {
        generation: 2,
        root_hwnd: 42,
        root_title: "Demo".into(),
        nodes: vec![changed_node],
        total_visited: 1,
        truncated: false,
        elapsed_us: 1200,
    };
    let diff = format_ax_diff(&s1, &s2);
    assert!(diff.contains("~ "));
    assert!(diff.contains("*FOCUS*"));
}

#[test]
fn live_windows_end_to_end_introspection_and_uia_step() {
    let engine = Arc::new(CubitEngine::new());
    let monitors = engine.list_monitors();
    assert!(!monitors.is_empty(), "Expected at least one monitor");

    // Test strict authorization guardrails (empty allowlist blocks ALL pointer, keyboard & UIA input!)
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        ..Default::default()
    });
    let blocked_click = engine.execute_actions(&[Action::Click {
        target: ActionTarget::Point { x: 500, y: 500 },
        button: Default::default(),
        clicks: 1,
        duration_ms: 0,
    }]);
    assert!(
        !blocked_click[0].ok,
        "Strict authorization should block unauthorized pointer clicks"
    );
    let blocked_key = engine.execute_actions(&[Action::TypeText {
        text: "should-never-type".into(),
        target: None,
        clear_first: false,
        delay_ms: 0,
    }]);
    assert!(
        !blocked_key[0].ok,
        "Strict authorization should block unauthorized keyboard input"
    );

    // Authorize ONLY our own process PID for the test target window
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_pids: vec![std::process::id()],
        ..Default::default()
    });

    // Spawn native Win32 test window for safe, deterministic closed-loop verification!
    let win = TestTargetWindow::spawn().expect("spawn test target window");
    std::thread::sleep(Duration::from_millis(120));

    // 1. Observe the test window via UIA + capture + PrintWindow + OCR
    let obs = engine
        .observe(&ObserveOptions {
            target: ObserveTarget::WindowHwnd { hwnd: win.hwnd },
            include_image: true,
            image_format: ImageFormat::Jpeg,
            overlay: OverlayMode::Som,
            include_uia: true,
            ax_format: AxFormat::Json,
            include_ocr: true,
            capture_occluded_window: true,
            ..Default::default()
        })
        .expect("observe test target");

    assert!(obs.image.is_some());
    let ax = obs.ax_tree.as_ref().expect("expected UIA tree");
    let btn_ref = ax
        .nodes
        .iter()
        .find(|n| n.name.contains("Increment Counter") && n.ref_id.is_some())
        .and_then(|n| n.ref_id.clone())
        .expect("UIA should find 'Increment Counter' button");
    let chk_ref = ax
        .nodes
        .iter()
        .find(|n| n.name.contains("Toggle Mode") && n.ref_id.is_some())
        .and_then(|n| n.ref_id.clone())
        .expect("UIA should find 'Toggle Mode' checkbox");

    // 2. Compound `step` using non-invasive UIA patterns (Invoke + Toggle) -> verify app counter & visual change!
    let step = engine
        .step(&StepRequest {
            actions: vec![
                Action::UiaInvoke { ref_id: btn_ref },
                Action::UiaToggle { ref_id: chk_ref },
            ],
            settle: SettleOptions {
                enabled: true,
                first_change_timeout_ms: 150,
                quiet_ms: 30,
                max_wait_ms: 300,
                ..Default::default()
            },
            observe: ObserveOptions {
                target: ObserveTarget::WindowHwnd { hwnd: win.hwnd },
                include_image: true,
                include_uia: true,
                ax_format: AxFormat::Diff,
                capture_occluded_window: true,
                auto_ocr_fallback: false,
                ..Default::default()
            },
        })
        .expect("step failed");

    assert!(step.actions.iter().all(|a| a.ok), "All UIA actions should succeed");
    assert_eq!(win.clicks(), 1, "Native Win32 button click count should increment to 1");
    assert_eq!(win.toggles(), 1, "Native Win32 checkbox toggle count should increment to 1");
    assert!(step.state_changed, "Step should detect state change");

    // 3. Multi-frame burst capture with contact sheet
    let burst = engine
        .capture_burst(&BurstCaptureOptions {
            target: ObserveTarget::WindowHwnd { hwnd: win.hwnd },
            count: 3,
            frame_skip: 0,
            interval_ms: 10,
            max_duration_ms: 200,
            only_changed: false,
            contact_sheet: true,
            capture_occluded_window: true,
            ..Default::default()
        })
        .expect("burst capture");
    assert!(burst.captured_count >= 1);
    assert!(burst.contact_sheet.is_some());

    // 4. Named Pipe IPC round-trip verification (unique test pipe name)
    let pipe_name = format!(r"\\.\pipe\cubit-test-{}", std::process::id());
    let srv_eng = Arc::clone(&engine);
    let srv_pipe = pipe_name.clone();
    std::thread::spawn(move || {
        let _ = run_pipe_server(srv_eng, &srv_pipe);
    });
    std::thread::sleep(Duration::from_millis(60));

    let mut client = PipeClient::connect(&pipe_name, 500).expect("pipe connect");
    let t0 = Instant::now();
    let ping = client.call("ping", json!({})).expect("pipe ping");
    let rtt_us = t0.elapsed().as_micros();
    assert!(ping.ok);
    eprintln!("Named Pipe ping RTT: {} us (server {} us)", rtt_us, ping.server_us);

    // 5. Verify WindowResponsive (WM_NULL), live ElementSelector, and human takeover detection!
    let resp = engine
        .wait_for(&WaitCondition::WindowResponsive {
            hwnd: win.hwnd,
            timeout_ms: 500,
        })
        .expect("window_responsive");
    assert!(resp.satisfied, "Test target window should respond to WM_NULL");

    let script_ok = engine
        .run_script(&ScriptRequest {
            steps: vec![ScriptStep::Assert {
                condition: ScriptCondition::All {
                    conditions: vec![
                        ScriptCondition::ElementExists {
                            selector: ElementSelector {
                                control_type: Some("Button".into()),
                                name_contains: Some("Increment Counter".into()),
                                enabled_only: true,
                                hwnd: Some(win.hwnd),
                                ..Default::default()
                            },
                        },
                        ScriptCondition::Any {
                            conditions: vec![
                                ScriptCondition::WindowMinimized { hwnd: win.hwnd },
                                ScriptCondition::WindowExists {
                                    title_contains: Some("Cubit Latency Test Target".into()),
                                    process_name: None,
                                    pid: None,
                                },
                            ],
                        },
                    ],
                },
                message: Some("Increment button and window should exist".into()),
            }],
            interrupt_handlers: Vec::new(),
            max_total_ms: 1000,
            final_settle: None,
            final_observe: None,
        })
        .expect("script assert");
    assert!(script_ok.ok);

    // Simulate human mouse takeover baseline mismatch -> must abort cleanly!
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_pids: vec![std::process::id()],
        abort_on_user_mouse_move: true,
        user_move_threshold_px: 20,
        ..Default::default()
    });
    engine.input.record_agent_cursor(Point::new(-5000, -5000));
    let takeover = engine
        .run_script(&ScriptRequest {
            steps: vec![ScriptStep::Do {
                action: Action::Sleep { ms: 1 },
            }],
            interrupt_handlers: Vec::new(),
            max_total_ms: 500,
            final_settle: None,
            final_observe: None,
        })
        .expect("takeover check");
    assert!(
        takeover.user_takeover_aborted,
        "Human cursor displacement should trigger USER_TAKEOVER_DETECTED"
    );
    engine.input.clear_takeover_baseline();

    win.close();
}

#[test]
fn locked_guardrails_block_rpc_mutation_desktop_observe_and_window_leakage() {
    let engine = CubitEngine::new();
    let cfg = GuardrailsConfig {
        require_authorization: true,
        authorized_pids: vec![u32::MAX - 1],
        block_os_shortcuts: true,
        restrict_observe_to_authorized: true,
        locked: true,
        ..Default::default()
    };
    let applied = engine.try_set_guardrails(cfg).expect("initial lock succeeds");
    assert!(applied.locked);
    assert!(engine.is_guardrails_locked());

    // RPC mutation to clear or widen guardrails must be rejected.
    let rpc_clear = cubit::ipc::dispatch_rpc(
        &engine,
        "set_guardrails",
        serde_json::to_value(GuardrailsConfig::default()).unwrap(),
    );
    assert!(rpc_clear.is_err(), "set_guardrails RPC must fail while locked");

    // Spawning mystery workers must be rejected while locked.
    let rpc_mystery = cubit::ipc::dispatch_rpc(&engine, "launch_mystery", serde_json::json!({ "level": 1 }));
    assert!(rpc_mystery.is_err(), "launch_mystery RPC must fail while locked");

    // Desktop-wide observation must be blocked under restrict_observe_to_authorized.
    let desk_obs = engine.observe(&ObserveOptions {
        target: ObserveTarget::Desktop,
        include_image: false,
        include_uia: false,
        ..Default::default()
    });
    assert!(desk_obs.is_err(), "desktop observe must fail under strict_observe");

    // Window listing must hide all unauthorized desktop windows.
    assert!(
        engine.list_windows().is_empty(),
        "list_windows must not leak unauthorized desktop windows"
    );
}

#[test]
fn watch_idle_wake_exits_early_and_avoids_busy_spin() {
    let win = TestTargetWindow::spawn().expect("spawn test target window");
    let engine = CubitEngine::new();
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_hwnds: vec![win.hwnd],
        ..Default::default()
    });

    // Request a long max_wait_ms (5000ms) with a short idle_wake_ms (250ms) and min_wait_ms (150ms).
    // Even if DXGI returns early on unrelated desktop updates, watch must pace polls cleanly
    // (<< 100 polls instead of 20,000+ busy-spin polls) and exit early with idle_timed_out = true.
    let res = engine
        .watch(&cubit::types::WatchRequest {
            target: ObserveTarget::WindowHwnd { hwnd: win.hwnd },
            wake_on_contains: vec!["NEVER_APPEARING_SENTINEL_999".into()],
            max_wait_ms: 5000,
            poll_interval_ms: 25,
            min_wait_ms: 150,
            idle_wake_ms: Some(250),
            ..Default::default()
        })
        .expect("watch idle_wake");

    assert!(!res.matched, "should not match nonexistent sentinel");
    assert!(res.idle_timed_out, "should trigger idle_timed_out early");
    assert!(
        res.elapsed_us < 2_000_000,
        "watch with idle_wake_ms=250 should exit well before max_wait_ms=5000, took {}us",
        res.elapsed_us
    );
    assert!(
        res.frames_polled < 120,
        "watch loop must not busy-spin (got {} polls)",
        res.frames_polled
    );

    win.close();
}
