use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::{Parser, Subcommand};
use cubit::bench::run_benchmark;
use cubit::dpi::init_dpi_awareness;
use cubit::engine::CubitEngine;
use cubit::fuzz_interactions::run_interaction_fuzz_puzzle;
use cubit::fuzz_multiprocess::{run_multiproc_worker, run_multiprocess_fuzz_puzzle};
use cubit::fuzz_mutations::run_mutation_fuzz_puzzle;
use cubit::fuzz_sandbox::run_fuzz_puzzle;
use cubit::ipc::DEFAULT_PIPE_NAME;
use cubit::ipc::pipe_client::PipeClient;
use cubit::ipc::pipe_server::run_pipe_server;
use cubit::mcp::run_mcp_stdio;
use cubit::script::ScriptRequest;
use cubit::test_target::run_standalone_test_target;
use cubit::types::{
    Action, ActionTarget, AxFormat, BurstCaptureOptions, ImageFormat, IntrospectMode, MouseButton,
    ObserveOptions, ObserveTarget, OverlayMode, Rect, SettleOptions, StepRequest,
};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "cubit",
    version,
    about = "Ultra-low-latency Windows screen introspection and input engine for AI agents"
)]
struct Cli {
    /// Named Pipe path for daemon communication (default: \\.\pipe\cubit or CUBIT_PIPE env var)
    #[arg(long)]
    pipe: Option<String>,

    /// Bypass any running daemon and execute directly in-process
    #[arg(long)]
    standalone: bool,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run as a Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio
    Mcp {
        /// Also expose the warm Named Pipe daemon on a background thread
        #[arg(long)]
        also_serve_pipe: bool,
    },
    /// Run persistent warm Named Pipe daemon (keeps DXGI + UIA + WinEvent hot)
    Daemon,
    /// Observe screen + UIA accessibility tree (+ optional OCR and image output)
    Observe {
        /// Target: foreground | desktop | monitor:0 | title:<substr> | proc:<name> | hwnd:<hex/dec> | ref:@e1 | rect:x,y,w,h
        #[arg(long, default_value = "foreground")]
        target: String,
        /// Output image file path (optional)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Image format: jpeg or png
        #[arg(long, default_value = "jpeg")]
        format: String,
        /// Overlay mode: som | grid | both | none
        #[arg(long, default_value = "som")]
        overlay: String,
        /// Max encoded image width (0 = native resolution)
        #[arg(long, default_value_t = 1280)]
        max_width: u32,
        /// Capture specific window even if occluded (PrintWindow)
        #[arg(long)]
        occluded: bool,
        /// Force native Windows OCR
        #[arg(long)]
        ocr: bool,
        /// Skip UIA tree extraction
        #[arg(long)]
        no_uia: bool,
        /// Skip image capture
        #[arg(long)]
        no_image: bool,
        /// Print raw JSON instead of compact summary
        #[arg(long)]
        json: bool,
    },
    /// Capture a multi-frame burst sequence with frame skipping and optional contact sheet
    Burst {
        #[arg(long, default_value = "foreground")]
        target: String,
        #[arg(long, default_value_t = 6)]
        count: u32,
        #[arg(long, default_value_t = 0)]
        skip: u32,
        #[arg(long, default_value_t = 50)]
        interval_ms: u64,
        #[arg(long, default_value_t = 1500)]
        max_duration_ms: u64,
        /// Keep static/unchanged frames too
        #[arg(long)]
        include_unchanged: bool,
        /// Pack all frames into one timestamped contact sheet image
        #[arg(long)]
        contact_sheet: bool,
        /// Output file path (for contact sheet, or prefix for individual frames)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Execute a JSON StepRequest (actions + smart settle + observe)
    Step {
        /// JSON string for StepRequest (or array of Action objects)
        json_payload: String,
    },
    /// Execute a local interwoven JSON ScriptRequest (actions, focus validation, branching, loops)
    Script {
        json_payload: String,
    },
    /// Run live chaotic seeded Fuzz UI puzzle sandboxes (Tiers 1..=20) and profile solve latency
    Fuzz {
        /// PRNG seed (default: 42)
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Tier 1..=20, or 0 to run all 20 tiers in sequence
        #[arg(long, default_value_t = 0)]
        tier: u8,
        /// Introspection mode: auto | win32_fast | uia
        #[arg(long, default_value = "auto")]
        mode: String,
        /// Action strategy: hardware (pure SendInput mouse+keys) | hybrid (native UIA/Win32 + SendInput)
        #[arg(long, default_value = "hardware")]
        strategy: String,
        #[arg(long)]
        json: bool,
    },
    /// Click at x,y or @eN element ref
    Click {
        /// Either "@e12" or "x,y"
        target: String,
        #[arg(long, default_value = "left")]
        button: String,
        #[arg(long, default_value_t = 1)]
        clicks: u32,
    },
    /// Type Unicode text in one batched SendInput syscall
    Type {
        text: String,
        #[arg(long)]
        clear: bool,
    },
    /// Press key or chord (e.g. "Ctrl+Shift+P", "Enter", "Alt+F4")
    Key {
        keys: String,
        #[arg(long, default_value_t = 1)]
        repeat: u32,
    },
    /// List physical monitors and Z-ordered windows
    Windows,
    /// Run native Windows OCR on target
    Ocr {
        #[arg(long, default_value = "foreground")]
        target: String,
    },
    /// Show recent WinEvents
    Events {
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Run live microsecond latency benchmarks
    Bench {
        #[arg(long, default_value_t = 15)]
        iterations: usize,
        /// Also spawn native Win32 test window and measure closed-loop action->DXGI->observe latency
        #[arg(long)]
        closed_loop: bool,
        #[arg(long)]
        json: bool,
    },
    /// Launch the built-in native Win32 latency test target window
    TestTarget,
    /// Internal multi-process fuzz worker child process
    #[command(hide = true)]
    MpWorker {
        #[arg(long)]
        bus: String,
        #[arg(long)]
        role: String,
    },
}

fn parse_target_str(s: &str) -> Result<ObserveTarget> {
    if s.eq_ignore_ascii_case("foreground") || s.eq_ignore_ascii_case("fg") {
        return Ok(ObserveTarget::Foreground);
    }
    if s.eq_ignore_ascii_case("desktop") || s.eq_ignore_ascii_case("all") {
        return Ok(ObserveTarget::Desktop);
    }
    if let Some(rest) = s.strip_prefix("monitor:") {
        let index: usize = rest.parse()?;
        return Ok(ObserveTarget::Monitor { index });
    }
    if let Some(rest) = s.strip_prefix("title:") {
        return Ok(ObserveTarget::WindowTitle {
            query: rest.to_string(),
        });
    }
    if let Some(rest) = s.strip_prefix("proc:") {
        return Ok(ObserveTarget::ProcessName {
            name: rest.to_string(),
        });
    }
    if let Some(rest) = s.strip_prefix("hwnd:") {
        let hwnd = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)?
        } else {
            rest.parse()?
        };
        return Ok(ObserveTarget::WindowHwnd { hwnd });
    }
    if let Some(rest) = s.strip_prefix("ref:") {
        return Ok(ObserveTarget::ElementRef {
            ref_id: rest.to_string(),
            padding: 16,
        });
    }
    if let Some(rest) = s.strip_prefix("rect:") {
        let parts: Vec<i32> = rest
            .split(',')
            .map(|p| p.trim().parse::<i32>())
            .collect::<std::result::Result<_, _>>()?;
        if parts.len() != 4 {
            return Err(anyhow!("rect expects x,y,w,h"));
        }
        return Ok(ObserveTarget::Rect {
            rect: Rect::new(parts[0], parts[1], parts[2], parts[3]),
        });
    }
    Err(anyhow!(
        "Unrecognized target '{s}' (use foreground, desktop, monitor:N, title:..., proc:..., hwnd:..., ref:@eN, or rect:x,y,w,h)"
    ))
}

fn parse_action_target(s: &str) -> Result<ActionTarget> {
    if s.starts_with("@e") {
        Ok(ActionTarget::Ref(s.to_string()))
    } else if let Some((xs, ys)) = s.split_once(',') {
        Ok(ActionTarget::Point {
            x: xs.trim().parse()?,
            y: ys.trim().parse()?,
        })
    } else {
        Err(anyhow!("Target must be '@eN' or 'x,y', got '{s}'"))
    }
}

/// Calls the running warm daemon if available (sub-ms!), otherwise runs in-process.
fn resolve_pipe_name(cli: &Cli) -> String {
    cli.pipe
        .clone()
        .or_else(|| std::env::var("CUBIT_PIPE").ok())
        .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string())
}

fn call_daemon_or_local(cli: &Cli, method: &str, params: Value) -> Result<Value> {
    if !cli.standalone {
        let pipe = resolve_pipe_name(cli);
        if let Ok(mut client) = PipeClient::connect(&pipe, 40) {
            let resp = client.call(method, params)?;
            if resp.ok {
                return Ok(resp.result.unwrap_or(Value::Null));
            } else {
                return Err(anyhow!(
                    "{}",
                    resp.error.unwrap_or_else(|| "RPC error".into())
                ));
            }
        }
    }
    let engine = CubitEngine::new();
    cubit::ipc::dispatch_rpc(&engine, method, params)
}

fn main() -> Result<()> {
    init_dpi_awareness();

    // Always log to stderr so MCP stdio JSON-RPC on stdout is never corrupted.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    match &cli.cmd {
        Command::Mcp { also_serve_pipe } => {
            let engine = Arc::new(CubitEngine::new());
            if *also_serve_pipe {
                let eng = Arc::clone(&engine);
                let pipe = resolve_pipe_name(&cli);
                std::thread::Builder::new()
                    .name("cubit-pipe-bg".into())
                    .spawn(move || {
                        let _ = run_pipe_server(eng, &pipe);
                    })?;
            }
            run_mcp_stdio(engine)?;
        }
        Command::Daemon => {
            let engine = Arc::new(CubitEngine::new());
            let pipe = resolve_pipe_name(&cli);
            run_pipe_server(engine, &pipe)?;
        }
        Command::Observe {
            target,
            out,
            format,
            overlay,
            max_width,
            occluded,
            ocr,
            no_uia,
            no_image,
            json: as_json,
        } => {
            let opts = ObserveOptions {
                target: parse_target_str(target)?,
                include_image: !*no_image,
                image_format: if format.eq_ignore_ascii_case("png") {
                    ImageFormat::Png
                } else {
                    ImageFormat::Jpeg
                },
                max_width: *max_width,
                overlay: match overlay.to_ascii_lowercase().as_str() {
                    "none" => OverlayMode::None,
                    "grid" => OverlayMode::Grid,
                    "both" => OverlayMode::Both,
                    _ => OverlayMode::Som,
                },
                include_uia: !*no_uia,
                ax_format: AxFormat::Compact,
                include_ocr: *ocr,
                capture_occluded_window: *occluded,
                ..Default::default()
            };
            let val = call_daemon_or_local(&cli, "observe", serde_json::to_value(&opts)?)?;
            let obs: cubit::types::ObserveResult = serde_json::from_value(val.clone())?;

            if let Some(out_path) = out {
                if let Some(img) = &obs.image {
                    let bytes = BASE64.decode(&img.base64)?;
                    fs::write(out_path, &bytes)?;
                    eprintln!(
                        "Saved {} ({}x{}, {:.1} KB)",
                        out_path.display(),
                        img.width,
                        img.height,
                        bytes.len() as f64 / 1024.0
                    );
                }
            }

            if *as_json {
                let mut stripped = val;
                if let Some(img) = stripped.get_mut("image").and_then(|i| i.as_object_mut()) {
                    img.insert("base64".into(), Value::String("<omitted>".into()));
                }
                println!("{}", serde_json::to_string_pretty(&stripped)?);
            } else {
                println!(
                    "seq={} backend={} rect=({},{} {}x{}) total={:.2}ms (cap={:.2}ms uia={:.2}ms ocr={:.2}ms enc={:.2}ms)",
                    obs.frame_seq,
                    obs.capture_backend,
                    obs.capture_rect.x,
                    obs.capture_rect.y,
                    obs.capture_rect.width,
                    obs.capture_rect.height,
                    obs.timing.total_us as f64 / 1000.0,
                    obs.timing.capture_us as f64 / 1000.0,
                    obs.timing.uia_us as f64 / 1000.0,
                    obs.timing.ocr_us as f64 / 1000.0,
                    obs.timing.encode_us as f64 / 1000.0,
                );
                if let Some(w) = &obs.active_window {
                    println!(
                        "window=0x{:X} [{}] \"{}\" hung={} elevated={:?}",
                        w.hwnd, w.process_name, w.title, w.is_hung, w.is_elevated
                    );
                }
                for warn_msg in &obs.diagnostics.warnings {
                    println!("! {warn_msg}");
                }
                if let Some(ax) = &obs.ax_compact {
                    print!("{ax}");
                }
                if let Some(o) = &obs.ocr {
                    println!("OCR ({} lines, {:.2}ms):", o.lines.len(), o.elapsed_us as f64 / 1000.0);
                    for l in &o.lines {
                        println!("  \"{}\" ({},{})", l.text, l.rect.x, l.rect.y);
                    }
                }
            }
        }
        Command::Burst {
            target,
            count,
            skip,
            interval_ms,
            max_duration_ms,
            include_unchanged,
            contact_sheet,
            out,
        } => {
            let opts = BurstCaptureOptions {
                target: parse_target_str(target)?,
                count: *count,
                frame_skip: *skip,
                interval_ms: *interval_ms,
                max_duration_ms: *max_duration_ms,
                only_changed: !*include_unchanged,
                contact_sheet: *contact_sheet,
                ..Default::default()
            };
            let val = call_daemon_or_local(&cli, "capture_burst", serde_json::to_value(&opts)?)?;
            let res: cubit::types::BurstCaptureResult = serde_json::from_value(val)?;
            println!(
                "Captured {}/{} frames (skipped={}) in {:.2}ms via {}",
                res.captured_count,
                res.requested_count,
                res.skipped_frames,
                res.elapsed_us as f64 / 1000.0,
                res.capture_backend
            );
            if let Some(out_path) = out {
                if let Some(sheet) = &res.contact_sheet {
                    fs::write(out_path, BASE64.decode(&sheet.base64)?)?;
                    println!(
                        "Saved contact sheet {} ({}x{}, {:.1} KB)",
                        out_path.display(),
                        sheet.width,
                        sheet.height,
                        sheet.byte_len as f64 / 1024.0
                    );
                } else {
                    for f in &res.frames {
                        if let Some(img) = &f.image {
                            let stem = out_path
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("frame");
                            let ext = out_path
                                .extension()
                                .and_then(|s| s.to_str())
                                .unwrap_or("jpg");
                            let p = out_path.with_file_name(format!(
                                "{}_{:02}.{}",
                                stem,
                                f.index + 1,
                                ext
                            ));
                            fs::write(&p, BASE64.decode(&img.base64)?)?;
                        }
                    }
                    println!("Saved {} individual frame files", res.frames.len());
                }
            }
        }
        Command::Step { json_payload } => {
            let v: Value = serde_json::from_str(json_payload)?;
            let req: StepRequest = if v.is_array() {
                StepRequest {
                    actions: serde_json::from_value(v)?,
                    settle: SettleOptions::default(),
                    observe: ObserveOptions::default(),
                }
            } else {
                serde_json::from_value(v)?
            };
            let mut val = call_daemon_or_local(&cli, "step", serde_json::to_value(&req)?)?;
            if let Some(img) = val
                .pointer_mut("/observation/image")
                .and_then(|i| i.as_object_mut())
            {
                img.insert("base64".into(), Value::String("<omitted>".into()));
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Script { json_payload } => {
            let req: ScriptRequest = serde_json::from_str(json_payload)?;
            let val = call_daemon_or_local(&cli, "run_script", serde_json::to_value(&req)?)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Fuzz {
            seed,
            tier,
            mode,
            strategy,
            json: as_json,
        } => {
            let imode = match mode.to_ascii_lowercase().as_str() {
                "uia" => IntrospectMode::Uia,
                "win32_fast" | "fast" => IntrospectMode::Win32Fast,
                _ => IntrospectMode::Auto,
            };
            let use_native_hybrid = strategy.eq_ignore_ascii_case("hybrid");
            let engine = CubitEngine::new();
            let tiers: Vec<u8> = if *tier == 0 {
                (1..=20).collect()
            } else {
                vec![*tier]
            };
            let mut reports = Vec::new();
            for (idx, t) in tiers.iter().enumerate() {
                let s = seed.wrapping_add(idx as u64);
                if *t <= 5 {
                    reports.push(run_fuzz_puzzle(&engine, s, *t, imode, use_native_hybrid)?);
                } else if *t <= 10 {
                    reports.push(run_mutation_fuzz_puzzle(&engine, s, *t, imode)?);
                } else if *t <= 15 {
                    reports.push(run_interaction_fuzz_puzzle(&engine, s, *t, imode)?);
                } else {
                    reports.push(run_multiprocess_fuzz_puzzle(&engine, s, *t, imode)?);
                }
            }
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            } else {
                println!(
                    "{:<31} {:>6} {:>6} {:>4} {:>8} {:>7} {:>7} {:>7} {:>7} {:>7}  {}",
                    "Tier", "Seed", "Solved", "Err", "Total", "Intr", "OCR", "Px", "Input", "Modal", "Backend"
                );
                println!("{}", "-".repeat(112));
                for r in &reports {
                    println!(
                        "{:<31} {:>6} {:>6} {:>4} {:>6.2}ms {:>5.2}ms {:>5.2}ms {:>5.2}ms {:>5.2}ms {:>5.2}ms  {} ({} ctrls)",
                        r.tier_name,
                        r.seed,
                        if r.solved { "YES" } else { "NO" },
                        r.mistakes,
                        r.total_ms,
                        r.phases.introspect_us as f64 / 1000.0,
                        r.phases.ocr_us as f64 / 1000.0,
                        r.phases.pixel_probe_us as f64 / 1000.0,
                        r.phases.input_script_us as f64 / 1000.0,
                        r.phases.modal_recovery_us as f64 / 1000.0,
                        r.introspect_backend,
                        r.control_count
                    );
                    for n in &r.notes {
                        println!("    note: {n}");
                    }
                }
            }
        }
        Command::Click {
            target,
            button,
            clicks,
        } => {
            let btn = match button.to_ascii_lowercase().as_str() {
                "right" => MouseButton::Right,
                "middle" => MouseButton::Middle,
                "x1" => MouseButton::X1,
                "x2" => MouseButton::X2,
                _ => MouseButton::Left,
            };
            let act = Action::Click {
                target: parse_action_target(target)?,
                button: btn,
                clicks: *clicks,
                duration_ms: 0,
            };
            let val = call_daemon_or_local(&cli, "act", json!({ "actions": [act] }))?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Type { text, clear } => {
            let act = Action::TypeText {
                text: text.clone(),
                target: None,
                clear_first: *clear,
                delay_ms: 0,
            };
            let val = call_daemon_or_local(&cli, "act", json!({ "actions": [act] }))?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Key { keys, repeat } => {
            let act = Action::PressKey {
                keys: keys.clone(),
                repeat: *repeat,
            };
            let val = call_daemon_or_local(&cli, "act", json!({ "actions": [act] }))?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Windows => {
            let val = call_daemon_or_local(&cli, "list_windows", Value::Null)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Ocr { target } => {
            let val = call_daemon_or_local(
                &cli,
                "ocr",
                json!({ "target": parse_target_str(target)? }),
            )?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Events { limit } => {
            let val = call_daemon_or_local(&cli, "events", json!({ "limit": limit }))?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::Bench {
            iterations,
            closed_loop,
            json: as_json,
        } => {
            let engine = CubitEngine::new();
            let report = run_benchmark(&engine, (*iterations).clamp(3, 100), *closed_loop)?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Cubit Benchmark | backend={} | primary={}x{}",
                    report.capture_backend,
                    report.primary_monitor_rect.width,
                    report.primary_monitor_rect.height
                );
                println!(
                    "{:<38} {:>8} {:>8} {:>8} {:>8}  {}",
                    "Operation", "min", "p50", "p95", "max", "Detail"
                );
                println!("{}", "-".repeat(98));
                for m in &report.metrics {
                    println!(
                        "{:<38} {:>6.2}ms {:>6.2}ms {:>6.2}ms {:>6.2}ms  {}",
                        m.name, m.min_ms, m.p50_ms, m.p95_ms, m.max_ms, m.detail
                    );
                }
            }
        }
        Command::TestTarget => {
            run_standalone_test_target()?;
        }
        Command::MpWorker { bus, role } => {
            run_multiproc_worker(bus, role)?;
        }
    }

    Ok(())
}
