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

use std::sync::Mutex;

static LIVE_UI_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn live_windows_end_to_end_introspection_and_uia_step() {
    let _ui_guard = LIVE_UI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _ui_guard = LIVE_UI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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

#[test]
fn watch_multi_rule_continuous_and_stopping_reflexes() {
    let _ui_guard = LIVE_UI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let win = TestTargetWindow::spawn_topmost().expect("spawn topmost test target");
    let engine = CubitEngine::new();
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_hwnds: vec![win.hwnd],
        ..Default::default()
    });

    // Observe once to populate UIA refs and OCR baseline ("Count: 0").
    let obs = engine
        .observe(&ObserveOptions {
            target: ObserveTarget::WindowHwnd { hwnd: win.hwnd },
            include_image: false,
            include_ocr: true,
            include_uia: true,
            ..Default::default()
        })
        .expect("initial observe");
    let ax = obs.ax_compact.as_deref().unwrap_or("");
    let inc_ref = ax
        .lines()
        .find(|l| l.contains("Increment"))
        .and_then(|l| l.trim().split_whitespace().next())
        .expect("find Increment button ref")
        .to_string();

    // Initial action increments 0 -> 1.
    // Rule 1 (stop_after=false) sees "Count: 1" and increments 1 -> 2 while keeping watch alive.
    // Rule 2 (stop_after=true) sees "Count: 2" and increments 2 -> 3, then stops and returns!
    let res = engine
        .watch(&cubit::types::WatchRequest {
            target: ObserveTarget::WindowHwnd { hwnd: win.hwnd },
            initial_actions: vec![Action::UiaInvoke {
                ref_id: inc_ref.clone(),
            }],
            reflex_rules: vec![
                cubit::types::WatchReflexRule {
                    name: "step_at_1".into(),
                    match_contains: vec!["Count: 1".into(), "Count:1".into()],
                    actions: vec![Action::UiaInvoke {
                        ref_id: inc_ref.clone(),
                    }],
                    stop_after: false,
                    cooldown_ms: 50,
                    max_triggers: 1,
                    ..Default::default()
                },
                cubit::types::WatchReflexRule {
                    name: "finish_at_2".into(),
                    match_contains: vec!["Count: 2".into(), "Count:2".into()],
                    actions: vec![Action::UiaInvoke { ref_id: inc_ref.clone() }],
                    stop_after: true,
                    cooldown_ms: 0,
                    max_triggers: 1,
                    ..Default::default()
                },
            ],
            max_wait_ms: 5000,
            poll_interval_ms: 25,
            min_wait_ms: 40,
            idle_wake_ms: Some(2500),
            ..Default::default()
        })
        .expect("multi-rule watch");

    assert!(res.matched, "expected stopping reflex to match (diff={:?})", res.accumulated_diff_lines);
    assert_eq!(res.reflex_triggered.as_deref(), Some("finish_at_2"));
    assert_eq!(
        res.reflex_history.len(),
        2,
        "expected both continuous and stopping reflexes in history: {:?}",
        res.reflex_history
    );
    assert_eq!(res.reflex_history[0].rule_name, "step_at_1");
    assert!(!res.reflex_history[0].stopped);
    assert_eq!(res.reflex_history[1].rule_name, "finish_at_2");
    assert!(res.reflex_history[1].stopped);
    assert_eq!(win.clicks(), 3, "expected 3 total clicks across init + 2 reflexes");

    // Verify reset_baseline (`--fresh`): after "Count: 3" is already rendered on screen (in the
    // inter-turn gap after finish_at_2 incremented 2 -> 3), a fresh watch for "Count: 3" MUST NOT
    // match the stale already-visible line and should exit cleanly on idle_wake_ms!
    std::thread::sleep(std::time::Duration::from_millis(80));
    let fresh_res = engine
        .watch(&cubit::types::WatchRequest {
            target: ObserveTarget::WindowHwnd { hwnd: win.hwnd },
            wake_on_contains: vec!["Count: 3".into(), "Count:3".into()],
            max_wait_ms: 2000,
            poll_interval_ms: 25,
            min_wait_ms: 60,
            idle_wake_ms: Some(220),
            reset_baseline: true,
            ..Default::default()
        })
        .expect("fresh watch");
    assert!(
        !fresh_res.matched && fresh_res.idle_timed_out,
        "reset_baseline=true must ignore already-visible Count: 3 (got matched={} diff={:?})",
        fresh_res.matched,
        fresh_res.accumulated_diff_lines
    );

    win.close();
}

#[test]
fn watch_workspace_detects_spawned_window_and_returns_live_diff() {
    let _ui_guard = LIVE_UI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let my_pid = std::process::id();
    let engine = CubitEngine::new();
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_pids: vec![my_pid],
        restrict_observe_to_authorized: true,
        ..Default::default()
    });

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<u64>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let spawner = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(120));
        let win = TestTargetWindow::spawn().expect("spawn delayed window");
        let _ = ready_tx.send(win.hwnd);
        let _ = done_rx.recv_timeout(std::time::Duration::from_secs(5));
        win.close();
    });

    let res = engine
        .watch_workspace(&cubit::types::WorkspaceWatchRequest {
            pids: vec![my_pid],
            authorized_only: true,
            wake_on_new_window: true,
            observe_on_wake: true,
            max_wait_ms: 4000,
            poll_interval_ms: 30,
            ..Default::default()
        })
        .expect("watch_workspace");

    let spawned_hwnd = ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("receive spawned hwnd");
    let _ = done_tx.send(());
    let _ = spawner.join();

    assert!(res.matched, "watch_workspace should wake when new window spawns");
    assert!(
        res.events.iter().any(|e| matches!(
            e,
            cubit::types::WorkspaceWatchEvent::WindowOpened { hwnd, .. } if *hwnd == spawned_hwnd
        )),
        "expected WindowOpened event for 0x{:X}, got {:?}",
        spawned_hwnd,
        res.events
    );
    let obs = res
        .observation
        .expect("observe_on_wake should include unified workspace snapshot");
    assert!(
        obs.windows.iter().any(|w| w.window.hwnd == spawned_hwnd),
        "workspace observation should include the newly opened window 0x{:X}",
        spawned_hwnd
    );
}

#[test]
fn flight_recorder_zero_starvation_and_prompt_stop() {
    let _ui_guard = LIVE_UI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let win = TestTargetWindow::spawn_topmost().expect("spawn topmost test target");
    let engine = CubitEngine::new();
    let region = cubit::introspect::windows::get_window_by_hwnd(win.hwnd)
        .map(|w| w.rect)
        .expect("target rect");

    let st = engine.flight_recorder_start(cubit::types::FlightRecorderOptions {
        max_frames: 8,
        interval_ms: 80,
        max_width: 640,
        jpeg_quality: 75,
        region: Some(region),
    });
    assert!(st.running);
    assert_eq!(st.buffered_frames, 1, "start must record baseline frame");

    // Foreground capture calls must NOT stall waiting on a long AcquireNextFrame lock held by FlightRecorder.
    let mut max_cap_ms = 0u128;
    for _ in 0..12 {
        let t0 = std::time::Instant::now();
        let _ = engine.capture.capture_rect(region).expect("capture_rect");
        max_cap_ms = max_cap_ms.max(t0.elapsed().as_millis());
        std::thread::sleep(std::time::Duration::from_millis(12));
    }
    assert!(
        max_cap_ms < 50,
        "FlightRecorder starved foreground capture_rect (max={}ms)",
        max_cap_ms
    );

    let t_stop = std::time::Instant::now();
    let stopped = engine.flight_recorder_stop();
    let stop_ms = t_stop.elapsed().as_millis();
    assert!(!stopped.running);
    assert!(
        stop_ms < 75,
        "FlightRecorder stop() should return promptly in <=20ms slices (took {}ms)",
        stop_ms
    );

    win.close();
}

#[test]
fn watch_workspace_catches_process_exit_and_wakes_fast_via_winevent() {
    let _ui_guard = LIVE_UI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let engine = CubitEngine::new();

    // 1. Spawn a real child process kept alive solely by open piped stdin, then close stdin after 100ms.
    let mut child = std::process::Command::new("cmd.exe")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn cmd.exe child");
    let child_pid = child.id();
    let stdin_pipe = child.stdin.take().expect("piped stdin");

    let killer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(stdin_pipe);
    });

    let res = engine
        .watch_workspace(&cubit::types::WorkspaceWatchRequest {
            pids: vec![child_pid],
            authorized_only: false,
            wake_on_new_window: false,
            wake_on_window_close: false,
            wake_on_hang: false,
            wake_on_process_exit: true,
            observe_on_wake: false,
            max_wait_ms: 4000,
            poll_interval_ms: 25,
            ..Default::default()
        })
        .expect("watch_workspace process_exit");

    let _ = killer.join();
    let _ = child.wait();

    assert!(res.matched, "watch_workspace must detect headless child process exit");
    assert!(
        res.events.iter().any(|e| matches!(
            e,
            cubit::types::WorkspaceWatchEvent::ProcessExited { pid, .. } if *pid == child_pid
        )),
        "expected ProcessExited for pid {}, got {:?}",
        child_pid,
        res.events
    );

    // 2. Verify non-waking window events are preserved when idle_wake_ms expires cleanly!
    let my_pid = std::process::id();
    engine.set_guardrails(GuardrailsConfig {
        require_authorization: true,
        authorized_pids: vec![my_pid],
        ..Default::default()
    });
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<u64>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let spawner = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(60));
        let win = TestTargetWindow::spawn().expect("spawn delayed window");
        let _ = ready_tx.send(win.hwnd);
        let _ = done_rx.recv_timeout(std::time::Duration::from_secs(5));
        win.close();
    });

    let idle_res = engine
        .watch_workspace(&cubit::types::WorkspaceWatchRequest {
            pids: vec![my_pid],
            authorized_only: true,
            wake_on_new_window: false,
            wake_on_window_close: false,
            wake_on_hang: false,
            wake_on_process_exit: false,
            wake_on_title_contains: vec!["NEVER_MATCH_TITLE_999".into()],
            observe_on_wake: false,
            max_wait_ms: 3000,
            poll_interval_ms: 25,
            idle_wake_ms: Some(220),
            ..Default::default()
        })
        .expect("idle_wake watch_workspace");

    let spawned_hwnd = ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("receive spawned hwnd");
    let _ = done_tx.send(());
    let _ = spawner.join();

    assert!(!idle_res.matched, "should not match nonexistent title");
    assert!(idle_res.idle_timed_out, "should wake via idle_wake_ms");
    assert!(
        idle_res.events.iter().any(|e| matches!(
            e,
            cubit::types::WorkspaceWatchEvent::WindowOpened { hwnd, .. } if *hwnd == spawned_hwnd
        )),
        "non-waking WindowOpened event must be preserved on idle_wake exit, got {:?}",
        idle_res.events
    );
}
