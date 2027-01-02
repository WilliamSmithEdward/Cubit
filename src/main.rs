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
use cubit::mcp::{
    format_watch_text, format_workspace_text, format_workspace_watch_text, run_mcp_stdio,
};
use cubit::mystery_lab::run_mystery_worker;
use cubit::script::ScriptRequest;
use cubit::test_target::run_standalone_test_target;
use cubit::types::{
    Action, ActionTarget, AxFormat, BurstCaptureOptions, FlightRecorderDump, GuardrailsConfig,
    ImageFormat, IntrospectMode, MouseButton, ObserveOptions, ObserveTarget, OverlayMode, Rect,
    SettleOptions, StepRequest, WatchReflexRule, WatchRequest, WatchResult,
    WorkspaceObserveOptions, WorkspaceObserveResult, WorkspaceStepRequest, WorkspaceStepResult,
    WorkspaceWatchRequest, WorkspaceWatchResult,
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
    #[arg(long, global = true)]
    pipe: Option<String>,

    /// Bypass any running daemon and execute directly in-process
    #[arg(long, global = true)]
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
        /// Optional startup authorized process IDs (comma-separated)
        #[arg(long)]
        pids: Option<String>,
        /// Optional startup authorized window title patterns (comma-separated)
        #[arg(long)]
        titles: Option<String>,
        /// Optional startup authorized window HWNDs (comma-separated)
        #[arg(long)]
        hwnds: Option<String>,
        /// Require explicit window authorization on startup
        #[arg(long)]
        require_auth: bool,
        /// Auto-unocclude authorized target windows
        #[arg(long)]
        auto_unocclude: bool,
        /// Block OS shell-escape shortcuts (Win+*, Ctrl+Esc, Ctrl+Shift+Esc, Alt+Tab/Esc/F4/Space)
        #[arg(long)]
        block_os_shortcuts: bool,
        /// Restrict read-only observation, OCR, window lists, and WinEvents strictly to authorized targets
        #[arg(long)]
        strict_observe: bool,
        /// Permanently lock guardrails for the lifetime of this server (rejects all set_guardrails RPCs; implies --require-auth --block-os-shortcuts --strict-observe)
        #[arg(long)]
        lock_guardrails: bool,
    },
    /// Run persistent warm Named Pipe daemon (keeps DXGI + UIA + WinEvent hot)
    Daemon {
        /// Optional startup authorized process IDs (comma-separated)
        #[arg(long)]
        pids: Option<String>,
        /// Optional startup authorized window title patterns (comma-separated)
        #[arg(long)]
        titles: Option<String>,
        /// Optional startup authorized window HWNDs (comma-separated)
        #[arg(long)]
        hwnds: Option<String>,
        /// Require explicit window authorization on startup
        #[arg(long)]
        require_auth: bool,
        /// Auto-unocclude authorized target windows
        #[arg(long)]
        auto_unocclude: bool,
        /// Block OS shell-escape shortcuts (Win+*, Ctrl+Esc, Ctrl+Shift+Esc, Alt+Tab/Esc/F4/Space)
        #[arg(long)]
        block_os_shortcuts: bool,
        /// Restrict read-only observation, OCR, window lists, and WinEvents strictly to authorized targets
        #[arg(long)]
        strict_observe: bool,
        /// Permanently lock guardrails for the lifetime of this daemon (rejects all set_guardrails RPCs; implies --require-auth --block-os-shortcuts --strict-observe)
        #[arg(long)]
        lock_guardrails: bool,
    },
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
        /// Return only new/changed OCR lines since last snapshot of this target
        #[arg(long)]
        ocr_diff: bool,
        /// Window-relative sub-rect crop before OCR: x,y,w,h
        #[arg(long)]
        ocr_crop: Option<String>,
        /// DPI/resize-invariant normalized crop before OCR: x_frac,y_frac,w_frac,h_frac (0.0..1.0)
        #[arg(long)]
        ocr_crop_norm: Option<String>,
        /// Read full untruncated UIA ValuePattern text for matching `@eN` ref or node name substring (repeatable)
        #[arg(long = "read-value")]
        read_values: Vec<String>,
        /// Return only new/changed lines for `--read-value` since last observation/watch
        #[arg(long = "read-value-diff")]
        read_value_diff: bool,
        /// Detect unlabeled visual controls (icons, toolbar buttons, toggles) not covered by UIA/OCR
        #[arg(long = "detect-icons")]
        detect_icons: bool,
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
    /// Execute a JSON StepRequest (or concise --set / --invoke actions) + smart settle + observe
    Step {
        /// Optional JSON string or @file.json for StepRequest, WorkspaceStepRequest, or array of Actions
        json_payload: Option<String>,
        /// Read StepRequest/WorkspaceStepRequest JSON from a fixed file path (ideal for uniform auto-approve commands)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Shorthand zero-quoting action: UiaSetValue on `<ref>=<text>` (repeatable)
        #[arg(long = "set")]
        set_values: Vec<String>,
        /// Shorthand zero-quoting action: UiaSetValue on `<ref>=<text>` with a trailing newline `\n` for single-call submit (repeatable)
        #[arg(long = "set-line")]
        set_line_values: Vec<String>,
        /// Shorthand zero-quoting action: UiaToggle on `<ref>` (repeatable, runs before --invoke)
        #[arg(long = "toggle")]
        toggle_refs: Vec<String>,
        /// Shorthand zero-quoting action: UiaInvoke on `<ref>` (repeatable, runs after --set/--toggle)
        #[arg(long = "invoke")]
        invoke_refs: Vec<String>,
        /// Shorthand zero-quoting action: UiaSelect on `<ref>` (repeatable)
        #[arg(long = "select")]
        select_refs: Vec<String>,
        /// Shorthand zero-quoting action: Click on `@eN` or `x,y` (repeatable)
        #[arg(long = "click")]
        click_targets: Vec<String>,
        /// Output image file path for the post-step screenshot (or workspace contact sheet)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Max wait in ms for first reaction during smart settlement (default 180; use e.g. 900 for network/MUD)
        #[arg(long)]
        first_change_ms: Option<u64>,
        /// Quiet duration in ms after last visual update before finishing settlement (default 40)
        #[arg(long)]
        quiet_ms: Option<u64>,
        /// Hard upper bound in ms for smart settlement (auto-scaled when omitted)
        #[arg(long)]
        max_wait_ms: Option<u64>,
        /// Observe all tracked workspace processes and return cross-process causal deltas
        #[arg(short, long)]
        workspace: bool,
        /// Use diff AX format instead of full compact tree
        #[arg(short, long)]
        diff: bool,
        /// Run visual-vs-geometry anomaly audit (blank surfaces + orphaned overlays)
        #[arg(long)]
        visual_audit: bool,
        /// Override observation target for single-window step (e.g. hwnd:0x123456, title:Terminal)
        #[arg(long)]
        target: Option<String>,
        /// Capture target window even if occluded (PrintWindow + occluded smart settlement)
        #[arg(long)]
        occluded: bool,
        /// Run native Windows OCR (with reading-order row stitching)
        #[arg(long)]
        ocr: bool,
        /// Return only new/changed OCR lines since last observation
        #[arg(long)]
        ocr_diff: bool,
        /// Window-relative sub-rect crop before OCR: x,y,w,h
        #[arg(long)]
        ocr_crop: Option<String>,
        /// DPI/resize-invariant normalized crop before OCR: x_frac,y_frac,w_frac,h_frac (0.0..1.0)
        #[arg(long)]
        ocr_crop_norm: Option<String>,
        /// Early-exit prompt/ready sentinel substring checked against newly appeared OCR lines (repeatable)
        #[arg(long = "stop-ocr")]
        stop_ocr: Vec<String>,
        /// Minimum ms to wait before checking --stop-ocr sentinels (skips local terminal echo)
        #[arg(long)]
        min_settle_ms: Option<u64>,
        /// Read full untruncated UIA ValuePattern text for matching `@eN` ref or node name substring (repeatable)
        #[arg(long = "read-value")]
        read_values: Vec<String>,
        /// Return only new/changed lines for `--read-value` since last observation/watch
        #[arg(long = "read-value-diff")]
        read_value_diff: bool,
        /// Detect unlabeled visual controls (icons, toolbar buttons, toggles) not covered by UIA/OCR
        #[arg(long = "detect-icons")]
        detect_icons: bool,
        /// Skip UIA tree extraction on observe
        #[arg(long)]
        no_uia: bool,
        /// Skip image capture/encode on observe
        #[arg(long)]
        no_image: bool,
        /// Print raw JSON instead of concise agent summary
        #[arg(long)]
        json: bool,
    },
    /// Condition-gated local watcher with optional initial actions and sub-15ms local reflex rules
    Watch {
        /// Target window (e.g. hwnd:0x123456, title:Terminal)
        #[arg(long, default_value = "foreground")]
        target: String,
        /// Force occluded PrintWindow polling
        #[arg(long)]
        occluded: bool,
        /// Window-relative sub-rect crop before OCR: x,y,w,h
        #[arg(long)]
        ocr_crop: Option<String>,
        /// DPI/resize-invariant normalized crop before OCR: x_frac,y_frac,w_frac,h_frac (0.0..1.0)
        #[arg(long)]
        ocr_crop_norm: Option<String>,
        /// Poll a UIA ValuePattern node (`@eN` ref or node name substring) directly instead of pixel capture + OCR
        #[arg(long = "uia-value")]
        uia_value: Option<String>,
        /// Optional initial UiaSetValue action `<ref>=<text>` (repeatable)
        #[arg(long = "set")]
        set_values: Vec<String>,
        /// Optional initial UiaSetValue action `<ref>=<text>` with trailing `\n` for single-call submit (repeatable)
        #[arg(long = "set-line")]
        set_line_values: Vec<String>,
        /// Optional initial UiaInvoke action `<ref>` (repeatable)
        #[arg(long = "invoke")]
        invoke_refs: Vec<String>,
        /// Case-insensitive substring on newly appeared lines (including inter-turn backlog) that wakes the caller (repeatable)
        #[arg(long = "wake")]
        wake_patterns: Vec<String>,
        /// Case-insensitive substring that ONLY wakes on lines arriving *after* initial actions complete (repeatable)
        #[arg(long = "post-wake")]
        post_wake_patterns: Vec<String>,
        /// Case-insensitive substring that wakes immediately on match #1 (ignoring --post-wake-count) on post-action lines (repeatable)
        #[arg(long = "post-wake-any")]
        post_wake_urgent_patterns: Vec<String>,
        /// Number of post-action line matches required for --post-wake to wake (default 1)
        #[arg(long = "post-wake-count")]
        post_wake_count: Option<u32>,
        /// Skip executing initial actions if inter-turn backlog already matches a --wake pattern
        #[arg(long = "skip-actions-on-backlog-wake")]
        skip_actions_on_backlog_wake: bool,
        /// Exclude echoed initial-action text lines when counting --post-wake matches
        #[arg(long = "post-wake-ignore-echo")]
        post_wake_ignore_echo: bool,
        /// Reusable JSON file providing default watch rules/wakes/options (merged with inline flags)
        #[arg(long = "rules-file")]
        rules_file: Option<PathBuf>,
        /// Case-insensitive substring on newly appeared OCR lines that fires the local reflex (repeatable)
        #[arg(long = "reflex-match")]
        reflex_matches: Vec<String>,
        /// Local reflex UiaSetValue action `<ref>=<text>` fired immediately on --reflex-match (repeatable)
        #[arg(long = "reflex-set")]
        reflex_sets: Vec<String>,
        /// Local reflex UiaInvoke action `<ref>` fired immediately on --reflex-match (repeatable)
        #[arg(long = "reflex-invoke")]
        reflex_invokes: Vec<String>,
        /// Multi-rule reflex spec (repeatable):
        /// `<name>[:continue[:<cooldown_ms>[:<max_triggers>]]]:<pat1>|<pat2>[|!<excl>]=><act1>;;<act2>`
        /// where each action is `@ref=text`, `@ref`, `key:<chord>`, or `sleep:<ms>`
        #[arg(long = "rule")]
        rules: Vec<String>,
        /// Stateful suppression for a named `--rule` (repeatable): `<rule_name>:<ms>:<pattern>`
        /// (`ms=0` suppresses until `--rule-unsuppress` matches or watch ends)
        #[arg(long = "rule-suppress")]
        rule_suppresses: Vec<String>,
        /// Clear stateful suppression for a named `--rule` (repeatable): `<rule_name>:<pattern>`
        #[arg(long = "rule-unsuppress")]
        rule_unsuppresses: Vec<String>,
        /// Snapshot current ROI right before initial actions instead of evaluating inter-turn backlog
        #[arg(long)]
        fresh: bool,
        /// Max wall-clock wait in ms (default 12000)
        #[arg(long)]
        max_wait_ms: Option<u64>,
        /// Minimum ms after initial actions before evaluating wake/reflex rules (default 0)
        #[arg(long)]
        min_wait_ms: Option<u64>,
        /// Trailing coalesce ms after a wake match to catch companion lines (default 45)
        #[arg(long)]
        post_match_ms: Option<u64>,
        /// Optional inactivity guard in ms: return early if no new OCR lines arrive for this long after min_wait_ms
        #[arg(long)]
        idle_wake_ms: Option<u64>,
        /// Print raw JSON instead of concise summary
        #[arg(long)]
        json: bool,
    },
    /// Multi-process causal watcher for new modal dialogs, window closes, title matches, UI hangs, or process crashes
    WatchWorkspace {
        /// Comma-separated process IDs to monitor
        #[arg(long)]
        pids: Option<String>,
        /// Comma-separated window title substrings to monitor
        #[arg(long)]
        titles: Option<String>,
        /// Comma-separated process name substrings to monitor
        #[arg(long)]
        procs: Option<String>,
        /// Include non-authorized windows too
        #[arg(long)]
        all: bool,
        /// Optional title substring that wakes the watcher when any monitored window title matches (repeatable)
        #[arg(long = "wake-title")]
        wake_titles: Vec<String>,
        /// Do not run observe_workspace diff automatically on wake
        #[arg(long)]
        no_observe: bool,
        /// Max wall-clock wait in ms (default 12000)
        #[arg(long, default_value_t = 12000)]
        max_wait_ms: u64,
        /// Optional inactivity guard in ms
        #[arg(long)]
        idle_wake_ms: Option<u64>,
        /// Print raw JSON instead of concise summary
        #[arg(long)]
        json: bool,
    },
    /// Multi-process workspace introspection with unified `@e1..@eN` refs and cross-process causal deltas
    Workspace {
        /// Comma-separated process IDs to observe
        #[arg(long)]
        pids: Option<String>,
        /// Comma-separated window title substrings to observe
        #[arg(long)]
        titles: Option<String>,
        /// Comma-separated process name substrings to observe
        #[arg(long)]
        procs: Option<String>,
        /// Use diff AX format
        #[arg(short, long)]
        diff: bool,
        /// Include non-authorized windows too
        #[arg(long)]
        all: bool,
        /// Render a multi-window Set-of-Marks contact sheet image
        #[arg(long)]
        contact_sheet: bool,
        /// Run visual-vs-geometry anomaly audit (blank surfaces + orphaned overlays)
        #[arg(long)]
        visual_audit: bool,
        /// Skip OS process forensics telemetry
        #[arg(long)]
        no_forensics: bool,
        /// Skip contact sheet image capture (accepted for parity with observe/step)
        #[arg(long)]
        no_image: bool,
        /// Output path for contact sheet JPEG
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Control the daemon's retroactive pre-failure Flight Recorder ring buffer
    Flight {
        /// Action: start | stop | status | dump
        action: String,
        /// Max rolling frames kept in RAM (for start)
        #[arg(long, default_value_t = 24)]
        max_frames: usize,
        /// Dirty-poll interval in ms (for start)
        #[arg(long, default_value_t = 120)]
        interval_ms: u64,
        /// Number of most recent frames to dump (for dump)
        #[arg(long, default_value_t = 12)]
        last_n: usize,
        /// Output JPEG path for dumped replay contact sheet
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// View or configure safety guardrails on the running daemon
    Guardrails {
        /// Comma-separated authorized process IDs
        #[arg(long)]
        pids: Option<String>,
        /// Comma-separated authorized window title patterns
        #[arg(long)]
        titles: Option<String>,
        /// Comma-separated authorized window HWNDs
        #[arg(long)]
        hwnds: Option<String>,
        #[arg(long)]
        require_auth: bool,
        #[arg(long)]
        auto_unocclude: bool,
        /// Block OS shell-escape shortcuts (Win+*, Ctrl+Esc, Ctrl+Shift+Esc, Alt+Tab/Esc/F4/Space)
        #[arg(long)]
        block_os_shortcuts: bool,
        /// Restrict read-only observation, OCR, window lists, and WinEvents strictly to authorized targets
        #[arg(long)]
        strict_observe: bool,
        /// Permanently lock guardrails for the daemon's lifetime (one-way latch; implies --require-auth --block-os-shortcuts --strict-observe)
        #[arg(long)]
        lock: bool,
        /// Clear all guardrails back to default
        #[arg(long)]
        clear: bool,
    },
    /// Execute a local interwoven JSON ScriptRequest (actions, focus validation, branching, loops)
    Script {
        /// Optional JSON string or @file.json for ScriptRequest
        json_payload: Option<String>,
        /// Read ScriptRequest JSON from a file path (avoids PowerShell inline quoting issues)
        #[arg(long)]
        file: Option<PathBuf>,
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
    /// Launch a blind, non-deterministic multi-process IDE + Office mystery troubleshooting session
    LaunchMystery {
        /// Complexity level 1..=5 (default 5)
        #[arg(long, default_value_t = 5)]
        level: u8,
    },
    /// Check public outcome telemetry of a live mystery session (without revealing hidden faults)
    MysteryStatus {
        #[arg(long)]
        bus: String,
    },
    /// Stop and clean up a live mystery session
    MysteryStop {
        #[arg(long)]
        bus: String,
    },
    /// Internal multi-process fuzz worker child process
    #[command(hide = true)]
    MpWorker {
        #[arg(long)]
        bus: String,
        #[arg(long)]
        role: String,
    },
    /// Internal non-deterministic mystery worker child process
    #[command(hide = true)]
    MysteryWorker {
        #[arg(long)]
        bus: String,
        #[arg(long)]
        role: String,
    },
}

fn read_json_arg(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    let text = if let Some(path) = trimmed.strip_prefix('@') {
        fs::read_to_string(path.trim())
            .map_err(|e| anyhow!("Failed to read JSON payload file '{}': {e}", path.trim()))?
    } else if !trimmed.starts_with('{') && !trimmed.starts_with('[') && std::path::Path::new(trimmed).is_file() {
        fs::read_to_string(trimmed)
            .map_err(|e| anyhow!("Failed to read JSON payload file '{}': {e}", trimmed))?
    } else {
        raw.to_string()
    };
    Ok(serde_json::from_str(&text)?)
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

fn parse_rect_csv(s: &str) -> Result<Rect> {
    let parts: Vec<i32> = s
        .split(',')
        .map(|p| p.trim().parse::<i32>())
        .collect::<std::result::Result<_, _>>()?;
    if parts.len() != 4 {
        return Err(anyhow!("Expected rect x,y,w,h, got '{s}'"));
    }
    Ok(Rect::new(parts[0], parts[1], parts[2], parts[3]))
}

fn parse_norm_rect_csv(s: &str) -> Result<[f32; 4]> {
    let parts: Vec<f32> = s
        .split(',')
        .map(|p| p.trim().parse::<f32>())
        .collect::<std::result::Result<_, _>>()?;
    if parts.len() != 4 {
        return Err(anyhow!("Expected normalized rect xf,yf,wf,hf, got '{s}'"));
    }
    Ok([parts[0], parts[1], parts[2], parts[3]])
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

fn build_guardrails_from_cli(
    pids: &Option<String>,
    titles: &Option<String>,
    hwnds: &Option<String>,
    require_auth: bool,
    auto_unocclude: bool,
    block_os_shortcuts: bool,
    strict_observe: bool,
    lock: bool,
) -> Option<GuardrailsConfig> {
    if pids.is_none()
        && titles.is_none()
        && hwnds.is_none()
        && !require_auth
        && !auto_unocclude
        && !block_os_shortcuts
        && !strict_observe
        && !lock
    {
        return None;
    }
    let split_csv = |opt: &Option<String>| -> Vec<String> {
        opt.as_ref()
            .map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let authorized_pids: Vec<u32> = split_csv(pids)
        .into_iter()
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();
    let authorized_hwnds: Vec<u64> = split_csv(hwnds)
        .into_iter()
        .filter_map(|h| {
            if let Some(hex) = h.strip_prefix("0x").or_else(|| h.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                h.parse::<u64>().ok()
            }
        })
        .collect();
    let authorized_title_patterns = split_csv(titles);
    Some(GuardrailsConfig {
        require_authorization: lock
            || require_auth
            || !authorized_pids.is_empty()
            || !authorized_hwnds.is_empty()
            || !authorized_title_patterns.is_empty(),
        authorized_pids,
        authorized_hwnds,
        authorized_title_patterns,
        auto_unocclude,
        block_os_shortcuts: block_os_shortcuts || lock,
        restrict_observe_to_authorized: strict_observe || lock,
        locked: lock,
        ..Default::default()
    })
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
        Command::Mcp {
            also_serve_pipe,
            pids,
            titles,
            hwnds,
            require_auth,
            auto_unocclude,
            block_os_shortcuts,
            strict_observe,
            lock_guardrails,
        } => {
            let engine = Arc::new(CubitEngine::new());
            if let Some(cfg) = build_guardrails_from_cli(
                pids,
                titles,
                hwnds,
                *require_auth,
                *auto_unocclude,
                *block_os_shortcuts,
                *strict_observe,
                *lock_guardrails,
            ) {
                let _ = engine.try_set_guardrails(cfg)?;
            }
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
        Command::Daemon {
            pids,
            titles,
            hwnds,
            require_auth,
            auto_unocclude,
            block_os_shortcuts,
            strict_observe,
            lock_guardrails,
        } => {
            let engine = Arc::new(CubitEngine::new());
            if let Some(cfg) = build_guardrails_from_cli(
                pids,
                titles,
                hwnds,
                *require_auth,
                *auto_unocclude,
                *block_os_shortcuts,
                *strict_observe,
                *lock_guardrails,
            ) {
                let _ = engine.try_set_guardrails(cfg)?;
            }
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
            ocr_diff,
            ocr_crop,
            ocr_crop_norm,
            read_values,
            read_value_diff,
            detect_icons,
            no_uia,
            no_image,
            json: as_json,
        } => {
            let parsed_crop = ocr_crop.as_deref().map(parse_rect_csv).transpose()?;
            let parsed_crop_norm = ocr_crop_norm.as_deref().map(parse_norm_rect_csv).transpose()?;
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
                include_ocr: *ocr || *ocr_diff,
                ocr_crop: parsed_crop,
                ocr_crop_norm: parsed_crop_norm,
                ocr_diff: *ocr_diff,
                uia_read_values: read_values.clone(),
                uia_read_value_diff: *read_value_diff,
                detect_visual_controls: *detect_icons,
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
                for uv in &obs.uia_values {
                    println!(
                        "UIA_VALUE {} \"{}\" ({:.2}ms):\n{}",
                        uv.ref_id.as_deref().unwrap_or("-"),
                        uv.name,
                        uv.elapsed_us as f64 / 1000.0,
                        uv.value
                    );
                }
                if !obs.visual_controls.is_empty() {
                    println!("VISUAL_CONTROLS ({}):", obs.visual_controls.len());
                    for vc in &obs.visual_controls {
                        println!(
                            "  {} [{}] ({},{} {}x{}) center=({},{})",
                            vc.ref_id,
                            vc.kind,
                            vc.rect.x,
                            vc.rect.y,
                            vc.rect.width,
                            vc.rect.height,
                            vc.center.x,
                            vc.center.y
                        );
                    }
                }
                if let Some(diff_txt) = &obs.ocr_diff_text {
                    print!("{diff_txt}");
                } else if let Some(o) = &obs.ocr {
                    println!("OCR ({} lines, {:.2}ms):", o.lines.len(), o.elapsed_us as f64 / 1000.0);
                    for l in &o.lines {
                        println!("  {}", l.text);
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
        Command::Step {
            json_payload,
            file,
            set_values,
            set_line_values,
            toggle_refs,
            invoke_refs,
            select_refs,
            click_targets,
            out,
            first_change_ms,
            quiet_ms,
            max_wait_ms,
            workspace,
            diff,
            visual_audit,
            target,
            occluded,
            ocr,
            ocr_diff,
            ocr_crop,
            ocr_crop_norm,
            stop_ocr,
            min_settle_ms,
            read_values,
            read_value_diff,
            detect_icons,
            no_uia,
            no_image,
            json: as_json,
        } => {
            let mut shorthand_actions: Vec<Action> = Vec::new();
            for sv in set_values {
                let (r, val) = sv
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--set expects <ref>=<text>, got '{sv}'"))?;
                shorthand_actions.push(Action::UiaSetValue {
                    ref_id: r.trim().to_string(),
                    value: val.to_string(),
                });
            }
            for sv in set_line_values {
                let (r, val) = sv
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--set-line expects <ref>=<text>, got '{sv}'"))?;
                shorthand_actions.push(Action::UiaSetValue {
                    ref_id: r.trim().to_string(),
                    value: format!("{val}\n"),
                });
            }
            for tr in toggle_refs {
                shorthand_actions.push(Action::UiaToggle {
                    ref_id: tr.trim().to_string(),
                });
            }
            for ir in invoke_refs {
                shorthand_actions.push(Action::UiaInvoke {
                    ref_id: ir.trim().to_string(),
                });
            }
            for sr in select_refs {
                shorthand_actions.push(Action::UiaSelect {
                    ref_id: sr.trim().to_string(),
                });
            }
            for ct in click_targets {
                shorthand_actions.push(Action::Click {
                    target: parse_action_target(ct)?,
                    button: MouseButton::Left,
                    clicks: 1,
                    duration_ms: 0,
                });
            }
            let has_explicit_payload = file.is_some() || json_payload.is_some();
            let v: Value = if let Some(path) = file {
                let text = fs::read_to_string(path)
                    .map_err(|e| anyhow!("Failed to read --file '{}': {e}", path.display()))?;
                serde_json::from_str(&text)?
            } else if let Some(raw) = json_payload {
                read_json_arg(raw)?
            } else {
                serde_json::to_value(&shorthand_actions)?
            };
            if *workspace {
                let mut req: WorkspaceStepRequest = if v.is_array() {
                    WorkspaceStepRequest {
                        actions: serde_json::from_value(v)?,
                        settle: SettleOptions::default(),
                        workspace: WorkspaceObserveOptions {
                            ax_format: if *diff { AxFormat::Diff } else { AxFormat::Compact },
                            include_visual_audit: *visual_audit,
                            ..Default::default()
                        },
                    }
                } else {
                    serde_json::from_value(v)?
                };
                if has_explicit_payload && !shorthand_actions.is_empty() {
                    req.actions.extend(shorthand_actions);
                }
                if let Some(fc) = first_change_ms {
                    req.settle.first_change_timeout_ms = *fc;
                }
                if let Some(q) = quiet_ms {
                    req.settle.quiet_ms = *q;
                }
                if let Some(mw) = max_wait_ms {
                    req.settle.max_wait_ms = *mw;
                } else if first_change_ms.is_some() || quiet_ms.is_some() {
                    let headroom = req
                        .settle
                        .first_change_timeout_ms
                        .saturating_add(req.settle.quiet_ms.saturating_mul(4))
                        .max(1500);
                    req.settle.max_wait_ms = req.settle.max_wait_ms.max(headroom);
                }
                if *diff {
                    req.workspace.ax_format = AxFormat::Diff;
                }
                if *visual_audit {
                    req.workspace.include_visual_audit = true;
                }
                if out.is_some() {
                    req.workspace.include_contact_sheet = true;
                }
                let mut val = call_daemon_or_local(&cli, "step_workspace", serde_json::to_value(&req)?)?;
                if let Some(out_path) = out {
                    if let Some(b64) = val
                        .pointer("/observation/contact_sheet/base64")
                        .and_then(|v| v.as_str())
                    {
                        let bytes = BASE64.decode(b64)?;
                        fs::write(out_path, &bytes)?;
                        eprintln!(
                            "Saved workspace step contact sheet {} ({:.1} KB)",
                            out_path.display(),
                            bytes.len() as f64 / 1024.0
                        );
                    }
                }
                if let Some(cs) = val
                    .pointer_mut("/observation/contact_sheet")
                    .and_then(|i| i.as_object_mut())
                {
                    cs.insert("base64".into(), Value::String("<omitted>".into()));
                }
                if *as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let res: WorkspaceStepResult = serde_json::from_value(val)?;
                    println!(
                        "STEP_WORKSPACE actions={} settled={} workspace_changed={}",
                        res.actions.len(),
                        res.settled,
                        res.workspace_changed
                    );
                    for a in &res.actions {
                        println!(
                            "  [{}] {} ok={} ({:.2}ms) pt={:?} {}",
                            a.index,
                            a.action,
                            a.ok,
                            a.elapsed_us as f64 / 1000.0,
                            a.resolved_point,
                            a.note.as_deref().unwrap_or("")
                        );
                    }
                    print!("{}", format_workspace_text(&res.observation));
                }
            } else {
                let mut req: StepRequest = if v.is_array() {
                    StepRequest {
                        actions: serde_json::from_value(v)?,
                        settle: SettleOptions::default(),
                        observe: ObserveOptions::default(),
                    }
                } else {
                    serde_json::from_value(v)?
                };
                if has_explicit_payload && !shorthand_actions.is_empty() {
                    req.actions.extend(shorthand_actions);
                }
                if let Some(fc) = first_change_ms {
                    req.settle.first_change_timeout_ms = *fc;
                }
                if let Some(q) = quiet_ms {
                    req.settle.quiet_ms = *q;
                }
                if let Some(mw) = max_wait_ms {
                    req.settle.max_wait_ms = *mw;
                } else if first_change_ms.is_some() || quiet_ms.is_some() {
                    let headroom = req
                        .settle
                        .first_change_timeout_ms
                        .saturating_add(req.settle.quiet_ms.saturating_mul(4))
                        .max(1500);
                    req.settle.max_wait_ms = req.settle.max_wait_ms.max(headroom);
                }
                if *diff {
                    req.observe.ax_format = AxFormat::Diff;
                }
                if let Some(t) = target {
                    req.observe.target = parse_target_str(t)?;
                }
                if *occluded {
                    req.observe.capture_occluded_window = true;
                }
                if *ocr || *ocr_diff {
                    req.observe.include_ocr = true;
                }
                if *ocr_diff {
                    req.observe.ocr_diff = true;
                }
                if let Some(c) = ocr_crop {
                    req.observe.ocr_crop = Some(parse_rect_csv(c)?);
                }
                if let Some(cn) = ocr_crop_norm {
                    req.observe.ocr_crop_norm = Some(parse_norm_rect_csv(cn)?);
                }
                if !stop_ocr.is_empty() {
                    req.settle.stop_on_ocr_contains = stop_ocr.clone();
                }
                if let Some(ms) = min_settle_ms {
                    req.settle.min_settle_ms = *ms;
                }
                if !read_values.is_empty() {
                    req.observe.uia_read_values.extend(read_values.clone());
                }
                if *read_value_diff {
                    req.observe.uia_read_value_diff = true;
                }
                if *detect_icons {
                    req.observe.detect_visual_controls = true;
                }
                if *no_uia {
                    req.observe.include_uia = false;
                }
                if *no_image && out.is_none() {
                    req.observe.include_image = false;
                } else if out.is_some() {
                    req.observe.include_image = true;
                }
                let mut val = call_daemon_or_local(&cli, "step", serde_json::to_value(&req)?)?;
                if let Some(out_path) = out {
                    if let Some(b64) = val
                        .pointer("/observation/image/base64")
                        .and_then(|v| v.as_str())
                    {
                        let bytes = BASE64.decode(b64)?;
                        fs::write(out_path, &bytes)?;
                        eprintln!(
                            "Saved {} ({:.1} KB)",
                            out_path.display(),
                            bytes.len() as f64 / 1024.0
                        );
                    }
                }
                if let Some(img) = val
                    .pointer_mut("/observation/image")
                    .and_then(|i| i.as_object_mut())
                {
                    img.insert("base64".into(), Value::String("<omitted>".into()));
                }
                if *as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let step: cubit::types::StepResult = serde_json::from_value(val)?;
                    let t = &step.observation.timing;
                    let ocr_fp = step
                        .observation
                        .ocr
                        .as_ref()
                        .and_then(|o| o.fast_path.as_deref())
                        .unwrap_or("");
                    let ocr_tag = if ocr_fp.is_empty() {
                        String::new()
                    } else {
                        format!(" [{ocr_fp}]")
                    };
                    println!(
                        "STEP actions={} settled={} state_changed={} total={:.2}ms (act={:.2}ms first_chg={:?}ms settle={:.2}ms cap={:.2}ms ocr={:.2}ms{})",
                        step.actions.len(),
                        step.settled,
                        step.state_changed,
                        t.total_us as f64 / 1000.0,
                        t.actions_us as f64 / 1000.0,
                        t.first_change_us.map(|u| (u as f64 / 1000.0 * 10.0).round() / 10.0),
                        t.settle_us as f64 / 1000.0,
                        t.capture_us as f64 / 1000.0,
                        t.ocr_us as f64 / 1000.0,
                        ocr_tag,
                    );
                    for a in &step.actions {
                        println!(
                            "  [{}] {} ok={} ({:.2}ms) pt={:?} {}",
                            a.index,
                            a.action,
                            a.ok,
                            a.elapsed_us as f64 / 1000.0,
                            a.resolved_point,
                            a.note.as_deref().unwrap_or("")
                        );
                    }
                    for w in &step.observation.diagnostics.warnings {
                        println!("  ! {w}");
                    }
                    if let Some(ax) = &step.observation.ax_compact {
                        print!("{ax}");
                    }
                    for uv in &step.observation.uia_values {
                        println!(
                            "UIA_VALUE {} \"{}\" ({:.2}ms):\n{}",
                            uv.ref_id.as_deref().unwrap_or("-"),
                            uv.name,
                            uv.elapsed_us as f64 / 1000.0,
                            uv.value
                        );
                    }
                    if let Some(diff_txt) = &step.observation.ocr_diff_text {
                        print!("{diff_txt}");
                    } else if let Some(o) = &step.observation.ocr {
                        println!(
                            "OCR ({} lines, {:.2}ms):",
                            o.lines.len(),
                            o.elapsed_us as f64 / 1000.0
                        );
                        for l in &o.lines {
                            println!("  {}", l.text);
                        }
                    }
                }
            }
        }
        Command::Watch {
            target,
            occluded,
            ocr_crop,
            ocr_crop_norm,
            uia_value,
            set_values,
            set_line_values,
            invoke_refs,
            wake_patterns,
            post_wake_patterns,
            post_wake_urgent_patterns,
            post_wake_count,
            skip_actions_on_backlog_wake,
            post_wake_ignore_echo,
            rules_file,
            reflex_matches,
            reflex_sets,
            reflex_invokes,
            rules,
            rule_suppresses,
            rule_unsuppresses,
            fresh,
            max_wait_ms,
            min_wait_ms,
            post_match_ms,
            idle_wake_ms,
            json: as_json,
        } => {
            let file_cfg = match rules_file {
                Some(path) => load_watch_rules_file(path)?,
                None => WatchRulesFile::default(),
            };

            let mut initial_actions = Vec::new();
            for sv in set_values {
                let (r, val) = sv
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--set expects <ref>=<text>, got '{sv}'"))?;
                initial_actions.push(Action::UiaSetValue {
                    ref_id: r.trim().to_string(),
                    value: val.to_string(),
                });
            }
            for sv in set_line_values {
                let (r, val) = sv
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--set-line expects <ref>=<text>, got '{sv}'"))?;
                initial_actions.push(Action::UiaSetValue {
                    ref_id: r.trim().to_string(),
                    value: format!("{val}\n"),
                });
            }
            for ir in invoke_refs {
                initial_actions.push(Action::UiaInvoke {
                    ref_id: ir.trim().to_string(),
                });
            }

            let mut merged_wake = file_cfg.wake;
            merged_wake.extend(wake_patterns.iter().cloned());
            let mut merged_post_wake = file_cfg.post_wake;
            merged_post_wake.extend(post_wake_patterns.iter().cloned());
            let mut merged_post_wake_urgent = file_cfg.post_wake_urgent;
            merged_post_wake_urgent.extend(post_wake_urgent_patterns.iter().cloned());
            let mut merged_rules = file_cfg.rules;
            merged_rules.extend(rules.iter().cloned());
            let mut merged_suppress = file_cfg.rule_suppress;
            merged_suppress.extend(rule_suppresses.iter().cloned());
            let mut merged_unsuppress = file_cfg.rule_unsuppress;
            merged_unsuppress.extend(rule_unsuppresses.iter().cloned());

            let mut reflex_rules = Vec::new();
            for spec in &merged_rules {
                reflex_rules.push(parse_watch_rule_spec(spec)?);
            }
            apply_watch_rule_suppressions(&mut reflex_rules, &merged_suppress, &merged_unsuppress)?;
            if !reflex_matches.is_empty() {
                let mut r_actions = Vec::new();
                for sv in reflex_sets {
                    let (r, val) = sv
                        .split_once('=')
                        .ok_or_else(|| anyhow!("--reflex-set expects <ref>=<text>, got '{sv}'"))?;
                    r_actions.push(Action::UiaSetValue {
                        ref_id: r.trim().to_string(),
                        value: val.to_string(),
                    });
                }
                for ir in reflex_invokes {
                    r_actions.push(Action::UiaInvoke {
                        ref_id: ir.trim().to_string(),
                    });
                }
                reflex_rules.push(WatchReflexRule {
                    name: "cli_reflex".into(),
                    match_contains: reflex_matches.clone(),
                    exclude_contains: Vec::new(),
                    actions: r_actions,
                    stop_after: true,
                    cooldown_ms: 0,
                    max_triggers: 0,
                    ..Default::default()
                });
            }

            let req = WatchRequest {
                target: parse_target_str(target)?,
                capture_occluded_window: *occluded,
                ocr_crop: ocr_crop.as_deref().map(parse_rect_csv).transpose()?,
                ocr_crop_norm: ocr_crop_norm
                    .as_deref()
                    .map(parse_norm_rect_csv)
                    .transpose()?,
                uia_value_source: uia_value.clone().or(file_cfg.uia_value),
                initial_actions,
                wake_on_contains: merged_wake,
                post_wake_on_contains: merged_post_wake,
                post_wake_urgent_on_contains: merged_post_wake_urgent,
                post_wake_count: post_wake_count.or(file_cfg.post_wake_count).unwrap_or(1),
                skip_actions_on_backlog_wake: *skip_actions_on_backlog_wake
                    || file_cfg.skip_actions_on_backlog_wake.unwrap_or(false),
                post_wake_ignore_echo: *post_wake_ignore_echo
                    || file_cfg.post_wake_ignore_echo.unwrap_or(false),
                reflex_rules,
                max_wait_ms: max_wait_ms.or(file_cfg.max_wait_ms).unwrap_or(12000),
                poll_interval_ms: 25,
                min_wait_ms: min_wait_ms.or(file_cfg.min_wait_ms).unwrap_or(0),
                post_match_ms: post_match_ms.or(file_cfg.post_match_ms).unwrap_or(45),
                idle_wake_ms: (*idle_wake_ms).or(file_cfg.idle_wake_ms),
                reset_baseline: *fresh,
            };

            let val = call_daemon_or_local(&cli, "watch", serde_json::to_value(&req)?)?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let res: WatchResult = serde_json::from_value(val)?;
                print!("{}", format_watch_text(&res));
            }
        }
        Command::WatchWorkspace {
            pids,
            titles,
            procs,
            all,
            wake_titles,
            no_observe,
            max_wait_ms,
            idle_wake_ms,
            json: as_json,
        } => {
            let parse_csv = |opt: &Option<String>| -> Vec<String> {
                opt.as_ref()
                    .map(|s| {
                        s.split(',')
                            .map(|p| p.trim().to_string())
                            .filter(|p| !p.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let parsed_pids: Vec<u32> = parse_csv(pids)
                .into_iter()
                .filter_map(|p| p.parse::<u32>().ok())
                .collect();
            let req = WorkspaceWatchRequest {
                pids: parsed_pids,
                title_patterns: parse_csv(titles),
                process_names: parse_csv(procs),
                authorized_only: !*all,
                wake_on_title_contains: wake_titles.clone(),
                observe_on_wake: !*no_observe,
                max_wait_ms: *max_wait_ms,
                idle_wake_ms: *idle_wake_ms,
                ..Default::default()
            };
            let val = call_daemon_or_local(&cli, "watch_workspace", serde_json::to_value(&req)?)?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let res: WorkspaceWatchResult = serde_json::from_value(val)?;
                print!("{}", format_workspace_watch_text(&res));
            }
        }
        Command::Workspace {
            pids,
            titles,
            procs,
            diff,
            all,
            contact_sheet,
            visual_audit,
            no_forensics,
            no_image,
            out,
            json: as_json,
        } => {
            let parse_csv = |opt: &Option<String>| -> Vec<String> {
                opt.as_ref()
                    .map(|s| {
                        s.split(',')
                            .map(|p| p.trim().to_string())
                            .filter(|p| !p.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let parsed_pids: Vec<u32> = parse_csv(pids)
                .into_iter()
                .filter_map(|p| p.parse::<u32>().ok())
                .collect();
            let opts = WorkspaceObserveOptions {
                pids: parsed_pids,
                title_patterns: parse_csv(titles),
                process_names: parse_csv(procs),
                authorized_only: !*all,
                ax_format: if *diff { AxFormat::Diff } else { AxFormat::Compact },
                include_contact_sheet: out.is_some() || (*contact_sheet && !*no_image),
                include_visual_audit: *visual_audit,
                include_forensics: !*no_forensics,
                ..Default::default()
            };
            let val = call_daemon_or_local(&cli, "observe_workspace", serde_json::to_value(&opts)?)?;
            let ws: WorkspaceObserveResult = serde_json::from_value(val.clone())?;
            if let Some(out_path) = out {
                if let Some(sheet) = &ws.contact_sheet {
                    let bytes = BASE64.decode(&sheet.base64)?;
                    fs::write(out_path, &bytes)?;
                    eprintln!(
                        "Saved workspace contact sheet {} ({}x{}, {:.1} KB)",
                        out_path.display(),
                        sheet.width,
                        sheet.height,
                        bytes.len() as f64 / 1024.0
                    );
                }
            }
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                print!("{}", format_workspace_text(&ws));
            }
        }
        Command::Flight {
            action,
            max_frames,
            interval_ms,
            last_n,
            out,
        } => {
            let params = json!({
                "action": action,
                "max_frames": max_frames,
                "interval_ms": interval_ms,
                "last_n": last_n,
            });
            let val = call_daemon_or_local(&cli, "flight_recorder", params)?;
            if action.eq_ignore_ascii_case("dump") {
                let dump: FlightRecorderDump = serde_json::from_value(val)?;
                if let Some(out_path) = out {
                    if let Some(sheet) = &dump.contact_sheet {
                        let bytes = BASE64.decode(&sheet.base64)?;
                        fs::write(out_path, &bytes)?;
                        eprintln!(
                            "Saved flight recorder replay {} ({}x{}, {:.1} KB)",
                            out_path.display(),
                            sheet.width,
                            sheet.height,
                            bytes.len() as f64 / 1024.0
                        );
                    }
                }
                println!(
                    "FLIGHT_RECORDER running={} buffered={}/{} captured={} dropped={} span={}ms",
                    dump.status.running,
                    dump.status.buffered_frames,
                    dump.status.max_frames,
                    dump.status.total_captured,
                    dump.status.dropped_frames,
                    dump.status.span_ms
                );
                let t0 = dump.frames.first().map(|f| f.timestamp_ms).unwrap_or(0);
                for f in &dump.frames {
                    println!(
                        "  #{} +{}ms trigger={} fg={} events={:?}",
                        f.index,
                        f.timestamp_ms.saturating_sub(t0),
                        f.trigger,
                        f.foreground_window,
                        f.recent_events
                    );
                }
            } else {
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        }
        Command::Guardrails {
            pids,
            titles,
            hwnds,
            require_auth,
            auto_unocclude,
            block_os_shortcuts,
            strict_observe,
            lock,
            clear,
        } => {
            if *clear {
                let val = call_daemon_or_local(
                    &cli,
                    "set_guardrails",
                    serde_json::to_value(GuardrailsConfig::default())?,
                )?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else if let Some(cfg) = build_guardrails_from_cli(
                pids,
                titles,
                hwnds,
                *require_auth,
                *auto_unocclude,
                *block_os_shortcuts,
                *strict_observe,
                *lock,
            ) {
                let val = call_daemon_or_local(&cli, "set_guardrails", serde_json::to_value(&cfg)?)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let val = call_daemon_or_local(&cli, "get_guardrails", Value::Null)?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        }
        Command::Script { json_payload, file } => {
            let v: Value = if let Some(path) = file {
                let text = fs::read_to_string(path)
                    .map_err(|e| anyhow!("Failed to read --file '{}': {e}", path.display()))?;
                serde_json::from_str(&text)?
            } else if let Some(raw) = json_payload {
                read_json_arg(raw)?
            } else {
                return Err(anyhow!("script requires either a JSON payload or --file <path>"));
            };
            let req: ScriptRequest = serde_json::from_value(v)?;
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
        Command::LaunchMystery { level } => {
            let val = call_daemon_or_local(&cli, "launch_mystery", json!({ "level": level }))?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::MysteryStatus { bus } => {
            let val = call_daemon_or_local(&cli, "mystery_status", json!({ "bus": bus }))?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::MysteryStop { bus } => {
            let val = call_daemon_or_local(&cli, "mystery_stop", json!({ "bus": bus }))?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        Command::MpWorker { bus, role } => {
            run_multiproc_worker(bus, role)?;
        }
        Command::MysteryWorker { bus, role } => {
            run_mystery_worker(bus, role)?;
        }
    }

    Ok(())
}

/// Parses a compact CLI `--rule` specification:
/// `<name>[:continue[:<cooldown_ms>[:<max_triggers>]]]:<pat1>|<pat2>[|!<excl>]=><act1>;;<act2>`
/// where each action is `@ref=text` (UiaSetValue), `@ref` (UiaInvoke), `key:<chord>`, or `sleep:<ms>`.
fn parse_watch_rule_spec(spec: &str) -> Result<WatchReflexRule> {
    let (lhs, rhs) = spec.split_once("=>").ok_or_else(|| {
        anyhow!(
            "--rule expects '<name>[:continue[:<cooldown_ms>[:<max_triggers>]]]:<pats>=><acts>', got '{spec}'"
        )
    })?;
    let (name_raw, rest) = lhs
        .split_once(':')
        .ok_or_else(|| anyhow!("--rule missing ':' between rule name and patterns in '{spec}'"))?;
    let name = name_raw.trim();
    if name.is_empty() {
        return Err(anyhow!("--rule name cannot be empty in '{spec}'"));
    }

    let mut stop_after = true;
    let mut cooldown_ms = 0u64;
    let mut max_triggers = 0u32;
    let pats_str = if let Some(after_cont) = rest.strip_prefix("continue:") {
        stop_after = false;
        if let Some((maybe_ms, after_ms)) = after_cont.split_once(':') {
            if let Ok(ms) = maybe_ms.trim().parse::<u64>() {
                cooldown_ms = ms;
                if let Some((maybe_max, after_max)) = after_ms.split_once(':') {
                    if let Ok(mt) = maybe_max.trim().parse::<u32>() {
                        max_triggers = mt;
                        after_max
                    } else {
                        after_ms
                    }
                } else {
                    after_ms
                }
            } else {
                after_cont
            }
        } else {
            after_cont
        }
    } else {
        rest
    };

    let mut match_contains = Vec::new();
    let mut exclude_contains = Vec::new();
    for raw_pat in pats_str.split('|') {
        let p = raw_pat.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(ex) = p.strip_prefix('!') {
            let ex = ex.trim();
            if !ex.is_empty() {
                exclude_contains.push(ex.to_string());
            }
        } else {
            match_contains.push(p.to_string());
        }
    }
    if match_contains.is_empty() {
        return Err(anyhow!("--rule '{name}' has no positive match patterns"));
    }

    let mut actions = Vec::new();
    for raw_act in rhs.split(";;") {
        let act = raw_act.trim();
        if act.is_empty() {
            continue;
        }
        if let Some(keys) = act.strip_prefix("key:") {
            actions.push(Action::PressKey {
                keys: keys.trim().to_string(),
                repeat: 1,
            });
        } else if let Some(ms_str) = act.strip_prefix("sleep:") {
            let ms: u64 = ms_str
                .trim()
                .parse()
                .map_err(|_| anyhow!("Invalid sleep ms in --rule '{name}': '{act}'"))?;
            actions.push(Action::Sleep { ms });
        } else if let Some((ref_id, val)) = act.split_once("+=") {
            actions.push(Action::UiaSetValue {
                ref_id: ref_id.trim().to_string(),
                value: format!("{val}\n"),
            });
        } else if let Some((ref_id, val)) = act.split_once('=') {
            actions.push(Action::UiaSetValue {
                ref_id: ref_id.trim().to_string(),
                value: val.to_string(),
            });
        } else if act.starts_with('@') {
            actions.push(Action::UiaInvoke {
                ref_id: act.to_string(),
            });
        } else {
            return Err(anyhow!(
                "Unsupported action '{act}' in --rule '{name}' (use @ref=val, @ref, key:<chord>, or sleep:<ms>)"
            ));
        }
    }
    if actions.is_empty() {
        return Err(anyhow!("--rule '{name}' must specify at least one action after '=>'"));
    }

    Ok(WatchReflexRule {
        name: name.to_string(),
        match_contains,
        exclude_contains,
        actions,
        stop_after,
        cooldown_ms,
        max_triggers,
        ..Default::default()
    })
}

fn apply_watch_rule_suppressions(
    rules: &mut [WatchReflexRule],
    suppresses: &[String],
    unsuppresses: &[String],
) -> Result<()> {
    for spec in suppresses {
        let (rule_name, rest) = spec.split_once(':').ok_or_else(|| {
            anyhow!("--rule-suppress expects '<rule_name>:<ms>:<pattern>', got '{spec}'")
        })?;
        let (ms_str, pat) = rest.split_once(':').ok_or_else(|| {
            anyhow!("--rule-suppress expects '<rule_name>:<ms>:<pattern>', got '{spec}'")
        })?;
        let ms: u64 = ms_str.trim().parse().map_err(|_| {
            anyhow!("Invalid suppress ms in --rule-suppress '{spec}'")
        })?;
        let pat = pat.trim();
        if pat.is_empty() {
            return Err(anyhow!("Empty pattern in --rule-suppress '{spec}'"));
        }
        let rule = rules
            .iter_mut()
            .find(|r| r.name == rule_name.trim())
            .ok_or_else(|| anyhow!("--rule-suppress references unknown rule '{rule_name}'"))?;
        rule.suppress_on_contains.push(pat.to_string());
        if ms > rule.suppress_ms {
            rule.suppress_ms = ms;
        }
    }
    for spec in unsuppresses {
        let (rule_name, pat) = spec.split_once(':').ok_or_else(|| {
            anyhow!("--rule-unsuppress expects '<rule_name>:<pattern>', got '{spec}'")
        })?;
        let pat = pat.trim();
        if pat.is_empty() {
            return Err(anyhow!("Empty pattern in --rule-unsuppress '{spec}'"));
        }
        let rule = rules
            .iter_mut()
            .find(|r| r.name == rule_name.trim())
            .ok_or_else(|| anyhow!("--rule-unsuppress references unknown rule '{rule_name}'"))?;
        rule.unsuppress_on_contains.push(pat.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stopping_and_continuous_watch_rule_specs() {
        let stop_rule = parse_watch_rule_spec("abort:Error|Fatal=>@e18=cancel;log;;@e19")
            .expect("parse stop rule");
        assert_eq!(stop_rule.name, "abort");
        assert!(stop_rule.stop_after);
        assert_eq!(stop_rule.cooldown_ms, 0);
        assert_eq!(stop_rule.match_contains, vec!["Error", "Fatal"]);
        assert_eq!(stop_rule.actions.len(), 2);

        let cont_rule = parse_watch_rule_spec("refresh:continue:1500:3:Ready|!Not Ready=>key:Enter;;sleep:50")
            .expect("parse continuous rule with max_triggers and exclusion");
        assert_eq!(cont_rule.name, "refresh");
        assert!(!cont_rule.stop_after);
        assert_eq!(cont_rule.cooldown_ms, 1500);
        assert_eq!(cont_rule.max_triggers, 3);
        assert_eq!(cont_rule.match_contains, vec!["Ready"]);
        assert_eq!(cont_rule.exclude_contains, vec!["Not Ready"]);
        assert_eq!(cont_rule.actions.len(), 2);
    }

    #[test]
    fn parses_step_toggle_out_max_wait_script_file_watch_fresh_and_workspace_no_image() {
        let step_cli = Cli::try_parse_from([
            "cubit",
            "step",
            "--toggle",
            "@e14",
            "--invoke",
            "@e15",
            "--out",
            "shot.jpg",
            "--max-wait-ms",
            "2500",
        ])
        .expect("parse step --toggle --invoke --out --max-wait-ms");
        match step_cli.cmd {
            Command::Step {
                toggle_refs,
                invoke_refs,
                out,
                max_wait_ms,
                ..
            } => {
                assert_eq!(toggle_refs, vec!["@e14"]);
                assert_eq!(invoke_refs, vec!["@e15"]);
                assert_eq!(out, Some(PathBuf::from("shot.jpg")));
                assert_eq!(max_wait_ms, Some(2500));
            }
            _ => panic!("expected Step command"),
        }

        let watch_cli = Cli::try_parse_from([
            "cubit",
            "watch",
            "--fresh",
            "--wake",
            "Done",
        ])
        .expect("parse watch --fresh");
        match watch_cli.cmd {
            Command::Watch { fresh, wake_patterns, .. } => {
                assert!(fresh);
                assert_eq!(wake_patterns, vec!["Done"]);
            }
            _ => panic!("expected Watch command"),
        }

        let script_cli =
            Cli::try_parse_from(["cubit", "script", "--file", "payload.json"])
                .expect("parse script --file");
        match script_cli.cmd {
            Command::Script { json_payload, file } => {
                assert!(json_payload.is_none());
                assert_eq!(file, Some(PathBuf::from("payload.json")));
            }
            _ => panic!("expected Script command"),
        }

        let ws_cli =
            Cli::try_parse_from(["cubit", "workspace", "--pids", "1234", "--no-image"])
                .expect("parse workspace --no-image");
        match ws_cli.cmd {
            Command::Workspace {
                pids, no_image, ..
            } => {
                assert_eq!(pids.as_deref(), Some("1234"));
                assert!(no_image);
            }
            _ => panic!("expected Workspace command"),
        }
    }

    #[test]
    fn parses_read_value_set_line_uia_value_and_submit_rule_action() {
        let obs_cli = Cli::try_parse_from([
            "cubit",
            "observe",
            "--no-image",
            "--read-value",
            "Status",
            "--read-value",
            "@e55",
            "--read-value-diff",
        ])
        .expect("parse observe --read-value --read-value-diff");
        match obs_cli.cmd {
            Command::Observe {
                read_values,
                read_value_diff,
                ..
            } => {
                assert_eq!(read_values, vec!["Status", "@e55"]);
                assert!(read_value_diff);
            }
            _ => panic!("expected Observe command"),
        }

        let step_cli = Cli::try_parse_from([
            "cubit",
            "step",
            "--set-line",
            "@e20=status",
            "--read-value",
            "Output",
            "--read-value-diff",
        ])
        .expect("parse step --set-line --read-value --read-value-diff");
        match step_cli.cmd {
            Command::Step {
                set_line_values,
                read_values,
                read_value_diff,
                ..
            } => {
                assert_eq!(set_line_values, vec!["@e20=status"]);
                assert_eq!(read_values, vec!["Output"]);
                assert!(read_value_diff);
            }
            _ => panic!("expected Step command"),
        }

        let watch_cli = Cli::try_parse_from([
            "cubit",
            "watch",
            "--uia-value",
            "Output",
            "--set-line",
            "@e20=ping",
            "--rule",
            "quick:Alert=>@e20+=ack",
        ])
        .expect("parse watch --uia-value --set-line --rule");
        match watch_cli.cmd {
            Command::Watch {
                uia_value,
                set_line_values,
                rules,
                ..
            } => {
                assert_eq!(uia_value.as_deref(), Some("Output"));
                assert_eq!(set_line_values, vec!["@e20=ping"]);
                let parsed = parse_watch_rule_spec(&rules[0]).expect("parse += rule");
                assert_eq!(parsed.actions.len(), 1);
                match &parsed.actions[0] {
                    Action::UiaSetValue { ref_id, value } => {
                        assert_eq!(ref_id, "@e20");
                        assert_eq!(value, "ack\n");
                    }
                    other => panic!("expected UiaSetValue, got {other:?}"),
                }
            }
            _ => panic!("expected Watch command"),
        }

        let mut name_rules = vec![
            parse_watch_rule_spec("cd:continue:ready=>Command input+=go").expect("parse name rule"),
        ];
        assert!(!name_rules[0].stop_after);
        match &name_rules[0].actions[0] {
            Action::UiaSetValue { ref_id, value } => {
                assert_eq!(ref_id, "Command input");
                assert_eq!(value, "go\n");
            }
            other => panic!("expected name-based UiaSetValue, got {other:?}"),
        }
        apply_watch_rule_suppressions(
            &mut name_rules,
            &["cd:15000:rate limited".to_string()],
            &["cd:limit cleared".to_string()],
        )
        .expect("apply rule suppressions");
        assert_eq!(name_rules[0].suppress_ms, 15000);
        assert_eq!(name_rules[0].suppress_on_contains, vec!["rate limited"]);
        assert_eq!(name_rules[0].unsuppress_on_contains, vec!["limit cleared"]);
    }

    #[test]
    fn parses_post_wake_count_and_watch_rules_file() {
        let cli = Cli::try_parse_from([
            "cubit",
            "watch",
            "--post-wake",
            "Prompt>",
            "--post-wake-any",
            "ERROR:",
            "--post-wake-count",
            "3",
            "--skip-actions-on-backlog-wake",
            "--post-wake-ignore-echo",
            "--rules-file",
            "preset.json",
        ])
        .expect("parse watch --post-wake --post-wake-any --post-wake-count --rules-file");
        match cli.cmd {
            Command::Watch {
                post_wake_patterns,
                post_wake_urgent_patterns,
                post_wake_count,
                skip_actions_on_backlog_wake,
                post_wake_ignore_echo,
                rules_file,
                max_wait_ms,
                ..
            } => {
                assert_eq!(post_wake_patterns, vec!["Prompt>"]);
                assert_eq!(post_wake_urgent_patterns, vec!["ERROR:"]);
                assert_eq!(post_wake_count, Some(3));
                assert!(skip_actions_on_backlog_wake);
                assert!(post_wake_ignore_echo);
                assert_eq!(rules_file.as_deref(), Some(std::path::Path::new("preset.json")));
                assert_eq!(max_wait_ms, None);
            }
            _ => panic!("expected Watch command"),
        }

        let parsed: WatchRulesFile = serde_json::from_str(
            r#"{
                "uia_value": "App.Output",
                "wake": ["URGENT"],
                "post_wake": ["Prompt>"],
                "post_wake_urgent": ["ERROR:"],
                "post_wake_count": 2,
                "skip_actions_on_backlog_wake": true,
                "post_wake_ignore_echo": true,
                "rules": ["cd:continue:ready=>App.Input+=go"],
                "rule_suppress": ["cd:10000:paused"],
                "rule_unsuppress": ["cd:resumed"],
                "max_wait_ms": 20000,
                "post_match_ms": 60
            }"#,
        )
        .expect("parse WatchRulesFile JSON");
        assert_eq!(parsed.uia_value.as_deref(), Some("App.Output"));
        assert_eq!(parsed.wake, vec!["URGENT"]);
        assert_eq!(parsed.post_wake, vec!["Prompt>"]);
        assert_eq!(parsed.post_wake_urgent, vec!["ERROR:"]);
        assert_eq!(parsed.post_wake_count, Some(2));
        assert_eq!(parsed.skip_actions_on_backlog_wake, Some(true));
        assert_eq!(parsed.post_wake_ignore_echo, Some(true));
        assert_eq!(parsed.rules, vec!["cd:continue:ready=>App.Input+=go"]);
        assert_eq!(parsed.rule_suppress, vec!["cd:10000:paused"]);
        assert_eq!(parsed.rule_unsuppress, vec!["cd:resumed"]);
        assert_eq!(parsed.max_wait_ms, Some(20000));
        assert_eq!(parsed.post_match_ms, Some(60));
    }
}

/// Reusable JSON profile for `cubit watch --rules-file <path>`.
#[derive(Debug, Default, serde::Deserialize)]
struct WatchRulesFile {
    #[serde(default)]
    uia_value: Option<String>,
    #[serde(default)]
    wake: Vec<String>,
    #[serde(default)]
    post_wake: Vec<String>,
    #[serde(default)]
    post_wake_urgent: Vec<String>,
    #[serde(default)]
    post_wake_count: Option<u32>,
    #[serde(default)]
    skip_actions_on_backlog_wake: Option<bool>,
    #[serde(default)]
    post_wake_ignore_echo: Option<bool>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    rule_suppress: Vec<String>,
    #[serde(default)]
    rule_unsuppress: Vec<String>,
    #[serde(default)]
    max_wait_ms: Option<u64>,
    #[serde(default)]
    min_wait_ms: Option<u64>,
    #[serde(default)]
    post_match_ms: Option<u64>,
    #[serde(default)]
    idle_wake_ms: Option<u64>,
}

fn load_watch_rules_file(path: &std::path::Path) -> Result<WatchRulesFile> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow!("Failed to read --rules-file '{}': {e}", path.display()))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    serde_json::from_str::<WatchRulesFile>(trimmed)
        .map_err(|e| anyhow!("Failed to parse --rules-file '{}' as JSON: {e}", path.display()))
}
