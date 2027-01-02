use crate::engine::CubitEngine;
use crate::ipc::dispatch_rpc;
use crate::script::ScriptResult;
use crate::types::{
    BurstCaptureResult, FlightRecorderDump, ObserveResult, StepResult, WatchResult,
    WorkspaceObserveResult, WorkspaceStepResult, WorkspaceWatchEvent, WorkspaceWatchResult,
};
use anyhow::Result;
use serde_json::{Value, json};
use std::io::{self, BufRead, BufWriter, Write};
use std::sync::Arc;
use tracing::{debug, info};

const SERVER_NAME: &str = "cubit";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runs a native Model Context Protocol (MCP) JSON-RPC 2.0 stdio server over stdin/stdout,
/// keeping the `CubitEngine` warm in-process (zero IPC hop!) with native MCP image + text responses.
pub fn run_mcp_stdio(engine: Arc<CubitEngine>) -> Result<()> {
    info!("Cubit MCP stdio server ready (backend={})", engine.capture.backend_name());
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = BufWriter::new(stdout.lock());
    let mut line = String::with_capacity(8192);

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_json_line(&mut writer, &err_resp)?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        debug!("MCP recv method={method}");

        // Notifications have no `id` and must not receive a response.
        if id.is_none() {
            continue;
        }
        let id = id.unwrap();

        let response = match method {
            "initialize" => {
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": client_proto,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION
                        },
                        "instructions": "Cubit is an ultra-low-latency Windows screen introspection and input engine. Prefer calling Cubit over this persistent MCP server rather than spawning CLI subprocesses to avoid per-call shell startup latency. Prefer `step` (act + smart settle + observe in one round-trip), `watch` (with `uia_value_source`, local `reflex_rules`, and `post_wake_on_contains` for streaming UIs), and `@eN` refs from `observe` for surgical speed and accuracy. Use `ax_format: 'diff'` on consecutive turns and `capture_burst` for multi-frame animations or transitions."
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let call_result = execute_mcp_tool(&engine, tool_name, args);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": call_result
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        write_json_line(&mut writer, &response)?;
    }

    Ok(())
}

fn write_json_line(writer: &mut impl Write, val: &Value) -> Result<()> {
    serde_json::to_writer(&mut *writer, val)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn execute_mcp_tool(engine: &CubitEngine, tool: &str, args: Value) -> Value {
    match tool {
        "observe" => match dispatch_rpc(engine, "observe", args) {
            Ok(v) => match serde_json::from_value::<ObserveResult>(v) {
                Ok(obs) => format_observe_mcp(&obs),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "step" => match dispatch_rpc(engine, "step", args) {
            Ok(v) => match serde_json::from_value::<StepResult>(v) {
                Ok(step) => format_step_mcp(&step),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "capture_burst" => match dispatch_rpc(engine, "capture_burst", args) {
            Ok(v) => match serde_json::from_value::<BurstCaptureResult>(v) {
                Ok(burst) => format_burst_mcp(&burst),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "run_script" => match dispatch_rpc(engine, "run_script", args) {
            Ok(v) => match serde_json::from_value::<ScriptResult>(v) {
                Ok(res) => format_script_mcp(&res),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "observe_workspace" => match dispatch_rpc(engine, "observe_workspace", args) {
            Ok(v) => match serde_json::from_value::<WorkspaceObserveResult>(v) {
                Ok(ws) => format_workspace_mcp(&ws),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "step_workspace" => match dispatch_rpc(engine, "step_workspace", args) {
            Ok(v) => match serde_json::from_value::<WorkspaceStepResult>(v) {
                Ok(ws) => format_workspace_step_mcp(&ws),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "watch" => match dispatch_rpc(engine, "watch", args) {
            Ok(v) => match serde_json::from_value::<WatchResult>(v) {
                Ok(res) => format_watch_mcp(&res),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "watch_workspace" => match dispatch_rpc(engine, "watch_workspace", args) {
            Ok(v) => match serde_json::from_value::<WorkspaceWatchResult>(v) {
                Ok(res) => format_workspace_watch_mcp(&res),
                Err(e) => mcp_error(&e.to_string()),
            },
            Err(e) => mcp_error(&e.to_string()),
        },
        "flight_recorder" => {
            let is_dump = args.get("action").and_then(|v| v.as_str()) == Some("dump");
            match dispatch_rpc(engine, "flight_recorder", args) {
                Ok(v) if is_dump => match serde_json::from_value::<FlightRecorderDump>(v) {
                    Ok(dump) => format_flight_dump_mcp(&dump),
                    Err(e) => mcp_error(&e.to_string()),
                },
                Ok(v) => json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
                    }]
                }),
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        other => match dispatch_rpc(engine, other, args) {
            Ok(v) => json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
                }]
            }),
            Err(e) => mcp_error(&e.to_string()),
        },
    }
}

fn mcp_error(msg: &str) -> Value {
    json!({
        "isError": true,
        "content": [{ "type": "text", "text": msg }]
    })
}

fn format_observe_text(obs: &ObserveResult) -> String {
    let mut s = String::with_capacity(2048);
    s.push_str(&format!(
        "OBSERVE seq={} changed={} backend={} rect=({},{} {}x{}) dirty={}\n",
        obs.frame_seq,
        obs.frame_changed,
        obs.capture_backend,
        obs.capture_rect.x,
        obs.capture_rect.y,
        obs.capture_rect.width,
        obs.capture_rect.height,
        obs.dirty_rects.len()
    ));
    if let Some(w) = &obs.active_window {
        s.push_str(&format!(
            "WINDOW hwnd=0x{:X} pid={} proc=\"{}\" title=\"{}\" rect=({},{} {}x{}) fg={} hung={} elevated={:?}\n",
            w.hwnd,
            w.pid,
            w.process_name,
            w.title,
            w.rect.x,
            w.rect.y,
            w.rect.width,
            w.rect.height,
            w.is_foreground,
            w.is_hung,
            w.is_elevated
        ));
    }
    s.push_str(&format!(
        "CURSOR ({},{}) visible={} caret={:?} clip={:?} menu_mode={} movesize={}\n",
        obs.cursor.pos.x,
        obs.cursor.pos.y,
        obs.cursor.visible,
        obs.cursor.caret_rect,
        obs.cursor.clip_rect,
        obs.cursor.in_menu_mode,
        obs.cursor.in_movesize
    ));
    s.push_str(&format!(
        "TIMING total={:.2}ms (act={:.2}ms first_chg={:?}ms settle={:.2}ms cap={:.2}ms uia={:.2}ms ocr={:.2}ms ov={:.2}ms enc={:.2}ms)\n",
        obs.timing.total_us as f64 / 1000.0,
        obs.timing.actions_us as f64 / 1000.0,
        obs.timing.first_change_us.map(|u| (u as f64 / 1000.0 * 100.0).round() / 100.0),
        obs.timing.settle_us as f64 / 1000.0,
        obs.timing.capture_us as f64 / 1000.0,
        obs.timing.uia_us as f64 / 1000.0,
        obs.timing.ocr_us as f64 / 1000.0,
        obs.timing.overlay_us as f64 / 1000.0,
        obs.timing.encode_us as f64 / 1000.0,
    ));
    if let Some(img) = &obs.image {
        s.push_str(&format!(
            "IMAGE {} {}x{} ({:.1}KB) src=({},{} {}x{}) scale=({:.3},{:.3})\n",
            img.mime_type,
            img.width,
            img.height,
            img.byte_len as f64 / 1024.0,
            img.source_rect.x,
            img.source_rect.y,
            img.source_rect.width,
            img.source_rect.height,
            img.scale_x,
            img.scale_y
        ));
    }
    if obs.diagnostics.no_op_streak > 0 || !obs.diagnostics.warnings.is_empty() || obs.diagnostics.auto_ocr_triggered {
        s.push_str(&format!(
            "DIAGNOSTICS no_op_streak={} uia_timeout={} auto_ocr={} hung={} elevated={}\n",
            obs.diagnostics.no_op_streak,
            obs.diagnostics.uia_timed_out,
            obs.diagnostics.auto_ocr_triggered,
            obs.diagnostics.target_window_hung,
            obs.diagnostics.target_window_elevated
        ));
        for w in &obs.diagnostics.warnings {
            s.push_str(&format!("  ! {w}\n"));
        }
    }
    if !obs.events.is_empty() {
        s.push_str("EVENTS:\n");
        for ev in obs.events.iter().take(15) {
            s.push_str(&format!(
                "  #{} {} hwnd=0x{:X} {:?}\n",
                ev.seq, ev.kind, ev.hwnd, ev.title
            ));
        }
    }
    if let Some(ax) = &obs.ax_compact {
        s.push_str(ax);
    } else if let Some(tree) = &obs.ax_tree {
        s.push_str(&serde_json::to_string(tree).unwrap_or_default());
        s.push('\n');
    }
    if let Some(diff_txt) = &obs.ocr_diff_text {
        s.push_str(diff_txt);
    } else if let Some(ocr) = &obs.ocr {
        s.push_str(&format!(
            "OCR ({:.2}ms, {} lines):\n",
            ocr.elapsed_us as f64 / 1000.0,
            ocr.lines.len()
        ));
        for line in ocr.lines.iter().take(80) {
            let c = line.rect.center();
            s.push_str(&format!(
                "  \"{}\" ({},{} {}x{} c={},{})\n",
                line.text, line.rect.x, line.rect.y, line.rect.width, line.rect.height, c.x, c.y
            ));
        }
    }
    if let Some(wins) = &obs.windows {
        s.push_str(&format!("WINDOWS ({}):\n", wins.len()));
        for w in wins.iter().take(30) {
            s.push_str(&format!(
                "  z={} 0x{:X} [{}] \"{}\" ({},{} {}x{}){}\n",
                w.z_order,
                w.hwnd,
                w.process_name,
                w.title,
                w.rect.x,
                w.rect.y,
                w.rect.width,
                w.rect.height,
                if w.is_foreground { " *FG*" } else { "" }
            ));
        }
    }
    s
}

fn format_observe_mcp(obs: &ObserveResult) -> Value {
    let mut content = vec![json!({
        "type": "text",
        "text": format_observe_text(obs)
    })];
    if let Some(img) = &obs.image {
        content.push(json!({
            "type": "image",
            "data": img.base64,
            "mimeType": img.mime_type
        }));
    }
    json!({ "content": content })
}

fn format_step_mcp(step: &StepResult) -> Value {
    let mut header = format!(
        "STEP actions={} settled={} observed_change={} state_changed={}\n",
        step.actions.len(),
        step.settled,
        step.observed_change,
        step.state_changed
    );
    for a in &step.actions {
        header.push_str(&format!(
            "  [{}] {} ok={} ({:.2}ms) pt={:?} {}\n",
            a.index,
            a.action,
            a.ok,
            a.elapsed_us as f64 / 1000.0,
            a.resolved_point,
            a.note.as_deref().unwrap_or("")
        ));
    }
    header.push_str(&format_observe_text(&step.observation));

    let mut content = vec![json!({
        "type": "text",
        "text": header
    })];
    if let Some(img) = &step.observation.image {
        content.push(json!({
            "type": "image",
            "data": img.base64,
            "mimeType": img.mime_type
        }));
    }
    json!({ "content": content })
}

fn format_burst_mcp(burst: &BurstCaptureResult) -> Value {
    let mut text = format!(
        "BURST captured={}/{} skipped={} backend={} rect=({},{} {}x{}) elapsed={:.2}ms\n",
        burst.captured_count,
        burst.requested_count,
        burst.skipped_frames,
        burst.capture_backend,
        burst.capture_rect.x,
        burst.capture_rect.y,
        burst.capture_rect.width,
        burst.capture_rect.height,
        burst.elapsed_us as f64 / 1000.0
    );
    for f in &burst.frames {
        text.push_str(&format!(
            "  frame #{} +{}ms seq={} changed={} dirty={} hash={:016x}\n",
            f.index + 1,
            f.offset_ms,
            f.frame_seq,
            f.changed,
            f.dirty_rects.len(),
            f.hash
        ));
    }

    let mut content = vec![json!({ "type": "text", "text": text })];
    if let Some(sheet) = &burst.contact_sheet {
        content.push(json!({
            "type": "image",
            "data": sheet.base64,
            "mimeType": sheet.mime_type
        }));
    } else {
        for f in &burst.frames {
            if let Some(img) = &f.image {
                content.push(json!({
                    "type": "image",
                    "data": img.base64,
                    "mimeType": img.mime_type
                }));
            }
        }
    }
    json!({ "content": content })
}

pub fn format_workspace_text(ws: &WorkspaceObserveResult) -> String {
    let mut s = String::with_capacity(3072);
    s.push_str(&format!(
        "WORKSPACE procs={} windows={} changed={} elapsed={:.2}ms cursor=({},{} menu={} movesize={} clip={:?})\n",
        ws.process_count,
        ws.window_count,
        ws.any_changed,
        ws.elapsed_us as f64 / 1000.0,
        ws.cursor.pos.x,
        ws.cursor.pos.y,
        ws.cursor.in_menu_mode,
        ws.cursor.in_movesize,
        ws.cursor.clip_rect
    ));
    if !ws.causal_summary.is_empty() {
        s.push_str("CAUSAL_DELTAS:\n");
        for line in &ws.causal_summary {
            s.push_str(&format!("  * {line}\n"));
        }
    }
    if !ws.process_telemetry.is_empty() {
        s.push_str("PROCESS_FORENSICS:\n");
        for p in &ws.process_telemetry {
            if !p.alive {
                s.push_str(&format!("  ! pid={} [{}] {}\n", p.pid, p.process_name, p.status));
            } else {
                s.push_str(&format!(
                    "  pid={} [{}] cpu={:.1}% mem={}MB gdi={}({:+}) user={}({:+}) kids={}{}\n",
                    p.pid,
                    p.process_name,
                    p.cpu_percent,
                    p.working_set_kb / 1024,
                    p.gdi_handles,
                    p.gdi_baseline_delta,
                    p.user_handles,
                    p.user_baseline_delta,
                    p.child_pid_count,
                    p.hang_classification
                        .as_deref()
                        .map(|h| format!(" HANG={h}"))
                        .unwrap_or_default()
                ));
            }
        }
    }
    if !ws.visual_anomalies.is_empty() {
        s.push_str("VISUAL_ANOMALIES:\n");
        for a in &ws.visual_anomalies {
            s.push_str(&format!(
                "  ! [{}] pid={} 0x{:X} ({},{} {}x{}) {}\n",
                a.kind, a.pid, a.hwnd, a.rect.x, a.rect.y, a.rect.width, a.rect.height, a.details
            ));
        }
    }
    for warn in &ws.diagnostics.warnings {
        // Avoid duplicating alerts already surfaced in CAUSAL_DELTAS / VISUAL_ANOMALIES.
        if ws.causal_summary.iter().any(|c| c == warn) {
            continue;
        }
        s.push_str(&format!("  ! {warn}\n"));
    }
    for (idx, entry) in ws.windows.iter().enumerate() {
        let w = &entry.window;
        if !entry.changed && entry.ax_text.is_empty() {
            s.push_str(&format!(
                "[UNCHANGED {}] {}0x{:X} pid={} [{}] \"{}\" ({},{} {}x{}) backend={}\n",
                idx + 1,
                if w.is_foreground { "*FG* " } else { "" },
                w.hwnd,
                w.pid,
                w.process_name,
                w.title,
                w.rect.x,
                w.rect.y,
                w.rect.width,
                w.rect.height,
                entry.introspect_backend
            ));
            continue;
        }
        s.push_str(&format!(
            "\n--- [{}] {}0x{:X} pid={} [{}] \"{}\" ({},{} {}x{}) backend={} changed={} ---\n",
            idx + 1,
            if w.is_foreground { "*FG* " } else { "" },
            w.hwnd,
            w.pid,
            w.process_name,
            w.title,
            w.rect.x,
            w.rect.y,
            w.rect.width,
            w.rect.height,
            entry.introspect_backend,
            entry.changed
        ));
        s.push_str(&entry.ax_text);
    }
    s
}

fn format_flight_dump_mcp(dump: &FlightRecorderDump) -> Value {
    let mut text = format!(
        "FLIGHT_RECORDER running={} buffered={}/{} captured={} dropped={} span={}ms\n",
        dump.status.running,
        dump.status.buffered_frames,
        dump.status.max_frames,
        dump.status.total_captured,
        dump.status.dropped_frames,
        dump.status.span_ms
    );
    let t0 = dump.frames.first().map(|f| f.timestamp_ms).unwrap_or(0);
    for f in &dump.frames {
        text.push_str(&format!(
            "  #{} +{}ms trigger={} fg={} events={:?}\n",
            f.index,
            f.timestamp_ms.saturating_sub(t0),
            f.trigger,
            f.foreground_window,
            f.recent_events
        ));
    }
    let mut content = vec![json!({ "type": "text", "text": text })];
    if let Some(sheet) = &dump.contact_sheet {
        content.push(json!({
            "type": "image",
            "data": sheet.base64,
            "mimeType": sheet.mime_type
        }));
    }
    json!({ "content": content })
}

fn format_workspace_mcp(ws: &WorkspaceObserveResult) -> Value {
    let mut content = vec![json!({
        "type": "text",
        "text": format_workspace_text(ws)
    })];
    if let Some(sheet) = &ws.contact_sheet {
        content.push(json!({
            "type": "image",
            "data": sheet.base64,
            "mimeType": sheet.mime_type
        }));
    }
    json!({ "content": content })
}

fn format_workspace_step_mcp(step: &WorkspaceStepResult) -> Value {
    let mut text = format!(
        "STEP_WORKSPACE actions={} settled={} workspace_changed={}\n",
        step.actions.len(),
        step.settled,
        step.workspace_changed
    );
    for a in &step.actions {
        text.push_str(&format!(
            "  [{}] {} ok={} ({:.2}ms) pt={:?} {}\n",
            a.index,
            a.action,
            a.ok,
            a.elapsed_us as f64 / 1000.0,
            a.resolved_point,
            a.note.as_deref().unwrap_or("")
        ));
    }
    text.push_str(&format_workspace_text(&step.observation));
    let mut content = vec![json!({ "type": "text", "text": text })];
    if let Some(sheet) = &step.observation.contact_sheet {
        content.push(json!({
            "type": "image",
            "data": sheet.base64,
            "mimeType": sheet.mime_type
        }));
    }
    json!({ "content": content })
}

pub fn format_watch_text(res: &WatchResult) -> String {
    let fp = res.last_ocr_fast_path.as_deref().unwrap_or("");
    let idle_tag = if res.idle_timed_out { " idle_timeout=true" } else { "" };
    let mut s = format!(
        "WATCH matched={}{} pat={:?} reflex={:?} total={:.2}ms (act={:.2}ms cap={:.2}ms ocr={:.2}ms runs={} polls={} [{}])\n",
        res.matched,
        idle_tag,
        res.matched_pattern,
        res.reflex_triggered,
        res.elapsed_us as f64 / 1000.0,
        res.actions_us as f64 / 1000.0,
        res.total_cap_us as f64 / 1000.0,
        res.total_ocr_us as f64 / 1000.0,
        res.ocr_runs,
        res.frames_polled,
        fp,
    );
    for a in &res.initial_actions {
        s.push_str(&format!(
            "  [init {}] {} ok={} ({:.2}ms) {}\n",
            a.index,
            a.action,
            a.ok,
            a.elapsed_us as f64 / 1000.0,
            a.note.as_deref().unwrap_or("")
        ));
    }
    for ev in &res.reflex_history {
        s.push_str(&format!(
            "  [REFLEX @{}ms rule={} stopped={}] matched=\"{}\"\n",
            ev.at_ms, ev.rule_name, ev.stopped, ev.matched_line
        ));
        for a in &ev.actions {
            s.push_str(&format!(
                "    [{}] {} ok={} ({:.2}ms) {}\n",
                a.index,
                a.action,
                a.ok,
                a.elapsed_us as f64 / 1000.0,
                a.note.as_deref().unwrap_or("")
            ));
        }
    }
    if res.accumulated_diff_lines.is_empty() {
        s.push_str("WATCH DIFF (no new lines)\n");
    } else {
        s.push_str(&format!("WATCH DIFF (+{} lines):\n", res.accumulated_diff_lines.len()));
        for ln in &res.accumulated_diff_lines {
            s.push_str(&format!("+ {ln}\n"));
        }
    }
    s
}

fn format_watch_mcp(res: &WatchResult) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": format_watch_text(res)
        }]
    })
}

pub fn format_workspace_watch_text(res: &WorkspaceWatchResult) -> String {
    let idle_tag = if res.idle_timed_out { " idle_timeout=true" } else { "" };
    let mut s = format!(
        "WATCH_WORKSPACE matched={}{} reason={:?} events={} total={:.2}ms (act={:.2}ms polls={})\n",
        res.matched,
        idle_tag,
        res.trigger_reason,
        res.events.len(),
        res.elapsed_us as f64 / 1000.0,
        res.actions_us as f64 / 1000.0,
        res.polls
    );
    for a in &res.initial_actions {
        s.push_str(&format!(
            "  [init {}] {} ok={} ({:.2}ms) {}\n",
            a.index,
            a.action,
            a.ok,
            a.elapsed_us as f64 / 1000.0,
            a.note.as_deref().unwrap_or("")
        ));
    }
    for ev in &res.events {
        match ev {
            WorkspaceWatchEvent::WindowOpened {
                hwnd,
                pid,
                process_name,
                title,
                rect,
            } => s.push_str(&format!(
                "  * [OPENED] 0x{:X} pid={} [{}] \"{}\" ({},{} {}x{})\n",
                hwnd, pid, process_name, title, rect.x, rect.y, rect.width, rect.height
            )),
            WorkspaceWatchEvent::WindowClosed {
                hwnd,
                pid,
                process_name,
                title,
            } => s.push_str(&format!(
                "  * [CLOSED] 0x{:X} pid={} [{}] \"{}\"\n",
                hwnd, pid, process_name, title
            )),
            WorkspaceWatchEvent::TitleChanged {
                hwnd,
                pid,
                old_title,
                new_title,
            } => s.push_str(&format!(
                "  * [TITLE] 0x{:X} pid={} \"{}\" -> \"{}\"\n",
                hwnd, pid, old_title, new_title
            )),
            WorkspaceWatchEvent::WindowHung {
                hwnd,
                pid,
                process_name,
                title,
            } => s.push_str(&format!(
                "  * [HUNG] 0x{:X} pid={} [{}] \"{}\"\n",
                hwnd, pid, process_name, title
            )),
            WorkspaceWatchEvent::ProcessExited {
                pid,
                process_name,
                status,
            } => s.push_str(&format!(
                "  * [EXITED] pid={} [{}] {}\n",
                pid, process_name, status
            )),
        }
    }
    if let Some(obs) = &res.observation {
        s.push_str(&format_workspace_text(obs));
    }
    s
}

fn format_workspace_watch_mcp(res: &WorkspaceWatchResult) -> Value {
    let mut content = vec![json!({
        "type": "text",
        "text": format_workspace_watch_text(res)
    })];
    if let Some(sheet) = res.observation.as_ref().and_then(|o| o.contact_sheet.as_ref()) {
        content.push(json!({
            "type": "image",
            "data": sheet.base64,
            "mimeType": sheet.mime_type
        }));
    }
    json!({ "content": content })
}

fn format_script_mcp(res: &ScriptResult) -> Value {
    let mut text = format!(
        "SCRIPT ok={} steps={} elapsed={:.2}ms error={:?}\n",
        res.ok,
        res.steps_executed,
        res.elapsed_us as f64 / 1000.0,
        res.error
    );
    for t in &res.trace {
        let indent = "  ".repeat((t.depth as usize).min(4));
        text.push_str(&format!(
            "{}[{}] ok={} ({:.2}ms) {}\n",
            indent,
            t.label,
            t.ok,
            t.elapsed_us as f64 / 1000.0,
            t.detail.as_deref().unwrap_or("")
        ));
    }
    let mut content = vec![json!({ "type": "text", "text": text })];
    if let Some(obs) = &res.final_observation {
        content.push(json!({ "type": "text", "text": format_observe_text(obs) }));
        if let Some(img) = &obs.image {
            content.push(json!({
                "type": "image",
                "data": img.base64,
                "mimeType": img.mime_type
            }));
        }
    }
    json!({ "isError": !res.ok, "content": content })
}

fn target_schema() -> Value {
    json!({
        "type": "object",
        "description": "What region/window to snip: {type:'foreground'|'desktop'} or {type:'monitor',index:0} or {type:'window_hwnd',hwnd:123} or {type:'window_title',query:'Notepad'} or {type:'process_name',name:'code.exe'} or {type:'element_ref',ref_id:'@e5',padding:16} or {type:'rect',rect:{x,y,width,height}}"
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "observe",
            "description": "Ultra-fast parallel screen introspection: captures full desktop, monitor, active/specific app (even occluded via PrintWindow), element snip, or custom rect via DXGI GPU readback while simultaneously extracting a cached UIA accessibility tree (@eN refs), optional Set-of-Marks/grid overlay, native Windows OCR (auto-fallback on canvas/custom UI), recent WinEvents, and anti-stall diagnostics.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": target_schema(),
                    "include_image": { "type": "boolean", "default": true },
                    "image_format": { "type": "string", "enum": ["jpeg", "png"], "default": "jpeg" },
                    "jpeg_quality": { "type": "integer", "minimum": 10, "maximum": 100, "default": 78 },
                    "max_width": { "type": "integer", "default": 1280, "description": "Max image width in px (0 = full native resolution)" },
                    "overlay": { "type": "string", "enum": ["som", "grid", "both", "none"], "default": "som" },
                    "only_if_changed": { "type": "boolean", "default": false },
                    "since_frame_seq": { "type": "integer" },
                    "crop_to_dirty": { "type": "boolean", "default": false },
                    "include_uia": { "type": "boolean", "default": true },
                    "ax_format": { "type": "string", "enum": ["compact", "diff", "digest", "json"], "default": "compact" },
                    "introspect_mode": { "type": "string", "enum": ["auto", "win32_fast", "uia"], "default": "auto" },
                    "uia_max_depth": { "type": "integer", "default": 8 },
                    "uia_max_nodes": { "type": "integer", "default": 250 },
                    "uia_budget_ms": { "type": "integer", "default": 60 },
                    "include_offscreen": { "type": "boolean", "default": false },
                    "include_ocr": { "type": "boolean", "default": false },
                    "auto_ocr_fallback": { "type": "boolean", "default": true },
                    "capture_occluded_window": { "type": "boolean", "default": false },
                    "include_events": { "type": "boolean", "default": true },
                    "include_windows": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "step",
            "description": "Flagship single-round-trip agent loop primitive: executes 1..N input/UIA actions, performs event-driven smart settlement (DXGI dirty-rect + WinEvent quiet detection instead of blind sleep), runs parallel observe (AX diff + image), and returns stall/change diagnostics + exact microsecond timings.",
            "inputSchema": {
                "type": "object",
                "required": ["actions"],
                "properties": {
                    "actions": {
                        "type": "array",
                        "description": "Ordered list of actions: click, move, mouse_down, mouse_up, drag, staged_drag, scroll, scroll_until_visible, set_slider, type_text, press_key, key_down, key_up, key_script, ensure_focus, uia_invoke, uia_set_value, uia_toggle, uia_select, uia_expand, uia_focus, focus_window, click_ocr_text, wait_for, sleep",
                        "items": { "type": "object" }
                    },
                    "settle": {
                        "type": "object",
                        "properties": {
                            "enabled": { "type": "boolean", "default": true },
                            "first_change_timeout_ms": { "type": "integer", "default": 180 },
                            "quiet_ms": { "type": "integer", "default": 40 },
                            "max_wait_ms": { "type": "integer", "default": 600 }
                        }
                    },
                    "observe": { "type": "object", "description": "Same options as the `observe` tool (tip: set ax_format:'diff' for minimal tokens)" }
                }
            }
        },
        {
            "name": "capture_burst",
            "description": "Capture multiple sequential frames of the full screen, a window, or a sub-region with configurable frame_skip, interval_ms, change-only filtering, hard time budget, and optional timestamped contact_sheet packing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": target_schema(),
                    "count": { "type": "integer", "minimum": 1, "maximum": 60, "default": 5 },
                    "frame_skip": { "type": "integer", "minimum": 0, "default": 0 },
                    "interval_ms": { "type": "integer", "minimum": 0, "default": 50 },
                    "max_duration_ms": { "type": "integer", "default": 1500 },
                    "only_changed": { "type": "boolean", "default": true },
                    "contact_sheet": { "type": "boolean", "default": true },
                    "contact_sheet_cols": { "type": "integer", "default": 0 },
                    "image_format": { "type": "string", "enum": ["jpeg", "png"], "default": "jpeg" },
                    "jpeg_quality": { "type": "integer", "default": 78 },
                    "max_width": { "type": "integer", "default": 1280 },
                    "capture_occluded_window": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "act",
            "description": "Execute one or more input/UIA actions immediately without capturing a post-action screenshot.",
            "inputSchema": {
                "type": "object",
                "required": ["actions"],
                "properties": {
                    "actions": { "type": "array", "items": { "type": "object" } }
                }
            }
        },
        {
            "name": "wait_for",
            "description": "High-frequency local Rust wait predicate (zero LLM round-trips): visual_change, visual_settle, uia_element, window, window_responsive (WM_NULL unfreeze probe), ocr_text, or pixel_color.",
            "inputSchema": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["visual_change", "visual_settle", "uia_element", "window", "window_responsive", "ocr_text", "pixel_color"] },
                    "timeout_ms": { "type": "integer", "default": 2000 }
                }
            }
        },
        {
            "name": "list_windows",
            "description": "Instant physical monitor topology (DPI, rects) and Z-ordered visible windows with DWM bounds, PID, hung status, and UIPI elevation status.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "inspect_element",
            "description": "Deep UIA property, pattern, parent-chain, and child dump for a specific `@eN` ref or physical screen point `(x, y)`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref_id": { "type": "string" },
                    "x": { "type": "integer" },
                    "y": { "type": "integer" }
                }
            }
        },
        {
            "name": "ocr",
            "description": "Run native Windows 10/11 WinRT OCR on a window, monitor, desktop, or rect, returning exact clickable screen bounding boxes per word and line.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": target_schema(),
                    "capture_occluded_window": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "pixel_probe",
            "description": "Sub-millisecond 1x1 RGB pixel probe at physical screen coordinates (x, y).",
            "inputSchema": {
                "type": "object",
                "required": ["x", "y"],
                "properties": {
                    "x": { "type": "integer" },
                    "y": { "type": "integer" }
                }
            }
        },
        {
            "name": "events",
            "description": "Inspect or clear the live WinEvent ring buffer (foreground switches, focus changes, modal dialogs, popup menus, window lifecycle).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 50 },
                    "clear": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "run_script",
            "description": "Execute an ultra-low-latency local interwoven script of mouse clicks, batched KeyScript streams, EnsureFocus validation/recovery, live semantic selectors (with wait_ready_ms), WindowRelative moving-window tracking, declarative reactive interrupt_handlers (auto-recover from unexpected popups/minimization), If branching, RepeatUntil loops, Assert checks, and Checkpoints.",
            "inputSchema": {
                "type": "object",
                "required": ["steps"],
                "properties": {
                    "steps": { "type": "array", "items": { "type": "object" } },
                    "interrupt_handlers": { "type": "array", "items": { "type": "object" } },
                    "max_total_ms": { "type": "integer", "default": 10000 },
                    "final_settle": { "type": "object" },
                    "final_observe": { "type": "object" }
                }
            }
        },
        {
            "name": "set_guardrails",
            "description": "Configure strict user-safety boundaries: require_authorization allowlist (authorized_hwnds, authorized_pids, authorized_title_patterns, allowed_rect), abort_on_user_mouse_move human takeover yielding, auto_unocclude, dry_run, restore_cursor, or reset emergency kill-switch (Ctrl+Alt+Pause).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "require_authorization": { "type": "boolean" },
                    "authorized_hwnds": { "type": "array", "items": { "type": "integer" } },
                    "authorized_pids": { "type": "array", "items": { "type": "integer" } },
                    "authorized_title_patterns": { "type": "array", "items": { "type": "string" } },
                    "allowed_rect": { "type": "object" },
                    "allowed_hwnd": { "type": "integer" },
                    "allowed_pid": { "type": "integer" },
                    "dry_run": { "type": "boolean" },
                    "restore_cursor": { "type": "boolean" },
                    "abort_on_user_mouse_move": { "type": "boolean" },
                    "user_move_threshold_px": { "type": "integer" },
                    "auto_unocclude": { "type": "boolean" },
                    "kill_switch_tripped": { "type": "boolean" }
                }
            }
        },
        {
            "name": "observe_workspace",
            "description": "Multi-process / multi-window causal workspace observer: introspects ALL authorized or matching windows across separate OS processes simultaneously into ONE unified `@e1..@eN` reference namespace (including descendant WebView2/analyzer child PIDs, sibling Z-order occlusion culling, and Office MsoCommandBar/NetUIHWND island splicing), computes cross-process causal deltas, fuses ~3us OS process forensics (GDI/USER handle leaks, CPU% spin-hang vs 0%-CPU wait-deadlock, NTSTATUS crash exit codes), and optionally runs visual-vs-geometry anomaly checks (blank renderers + orphaned overlays) and packs a Set-of-Marks contact sheet.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pids": { "type": "array", "items": { "type": "integer" } },
                    "process_names": { "type": "array", "items": { "type": "string" } },
                    "title_patterns": { "type": "array", "items": { "type": "string" } },
                    "authorized_only": { "type": "boolean", "default": true },
                    "ax_format": { "type": "string", "enum": ["compact", "diff", "digest"], "default": "compact" },
                    "include_contact_sheet": { "type": "boolean", "default": false },
                    "include_visual_audit": { "type": "boolean", "default": false },
                    "include_forensics": { "type": "boolean", "default": true },
                    "compact_unchanged": { "type": "boolean", "default": true },
                    "max_width": { "type": "integer", "default": 1440 }
                }
            }
        },
        {
            "name": "step_workspace",
            "description": "Execute 1..N actions (click, hover, staged_drag, scroll_until_visible, set_slider, type_text, press_key, etc.), wait for event-driven desktop settlement, and immediately observe ALL tracked processes, returning exact cross-application causal deltas, OS process forensics, and unified `@e1..@eN` refs in one round-trip.",
            "inputSchema": {
                "type": "object",
                "required": ["actions"],
                "properties": {
                    "actions": { "type": "array", "items": { "type": "object" } },
                    "settle": { "type": "object" },
                    "workspace": { "type": "object" }
                }
            }
        },
        {
            "name": "flight_recorder",
            "description": "Retroactive pre-failure Flight Recorder ring buffer in the warm daemon: start/stop dirty-rect-gated rolling capture (zero idle overhead), check status, or dump the last N frames as a timestamped replay contact sheet + event timeline after a non-deterministic crash, hang, or visual tear.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["start", "stop", "status", "dump"] },
                    "max_frames": { "type": "integer", "default": 24 },
                    "interval_ms": { "type": "integer", "default": 120 },
                    "last_n": { "type": "integer", "default": 12 },
                    "max_width": { "type": "integer", "default": 1440 }
                }
            }
        },
        {
            "name": "watch",
            "description": "Condition-gated local Rust watcher with optional initial_actions, inactivity guard (idle_wake_ms), event-driven UIA ValuePattern streaming (uia_value_source), post-action wake filters (post_wake_on_contains / post_wake_urgent_on_contains / post_wake_count / post_wake_ignore_echo), backlog action abort (skip_actions_on_backlog_wake), and multi-rule sub-15ms local reflex_rules (supporting stopping and continuous stop_after=false reflexes with cooldown_ms, max_triggers, and stateful suppress_on_contains/suppress_ms/unsuppress_on_contains).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "object" },
                    "capture_occluded_window": { "type": "boolean", "default": false },
                    "ocr_crop": { "type": "object" },
                    "ocr_crop_norm": { "type": "array", "items": { "type": "number" }, "minItems": 4, "maxItems": 4 },
                    "uia_value_source": { "type": "string", "description": "Optional UIA @eN ref, AutomationId, or node name substring to watch via event-driven ValuePattern instead of pixel capture + OCR (sub-1ms, background-safe)." },
                    "initial_actions": { "type": "array", "items": { "type": "object" } },
                    "wake_on_contains": { "type": "array", "items": { "type": "string" }, "description": "Case-insensitive substrings on newly appeared lines (including inter-turn backlog) that wake immediately on match #1." },
                    "post_wake_on_contains": { "type": "array", "items": { "type": "string" }, "description": "Case-insensitive substrings counted only on post-action lines (or backlog when initial_actions is empty) until post_wake_count matches are seen." },
                    "post_wake_urgent_on_contains": { "type": "array", "items": { "type": "string" }, "description": "Case-insensitive substrings that wake immediately on match #1 (ignoring post_wake_count) strictly on post-action lines." },
                    "post_wake_count": { "type": "integer", "default": 1, "description": "Number of post_wake_on_contains line matches required to wake (default 1)." },
                    "skip_actions_on_backlog_wake": { "type": "boolean", "default": false, "description": "When true, if inter-turn backlog already matches wake_on_contains, return immediately without executing initial_actions." },
                    "post_wake_ignore_echo": { "type": "boolean", "default": false, "description": "When true, exclude lines containing submitted initial_actions text when counting post_wake_on_contains matches." },
                    "reflex_rules": {
                        "type": "array",
                        "description": "Ordered reflex rules: { name, match_contains, exclude_contains (optional), actions, stop_after (default true), cooldown_ms (default 0), max_triggers (default 0), suppress_on_contains (optional), suppress_ms (optional), unsuppress_on_contains (optional) }. Stopping rules (stop_after=true) and wake_on_contains take precedence over continuous rules on the same frame.",
                        "items": { "type": "object" }
                    },
                    "max_wait_ms": { "type": "integer", "default": 12000, "description": "Hard wall-clock timeout in ms (100..300000)." },
                    "poll_interval_ms": { "type": "integer", "default": 25 },
                    "min_wait_ms": { "type": "integer", "default": 0 },
                    "post_match_ms": { "type": "integer", "default": 45 },
                    "idle_wake_ms": { "type": "integer", "description": "Optional inactivity guard in ms after min_wait_ms (100..300000)." },
                    "reset_baseline": { "type": "boolean", "default": false, "description": "Snapshot current ROI right before initial_actions instead of evaluating inter-turn backlog" }
                }
            }
        },
        {
            "name": "watch_workspace",
            "description": "Multi-process causal workspace watcher: monitors all matching / authorized OS processes and windows simultaneously for newly spawned modal dialogs/popups, window closures, title matches, UI message-pump hangs (COM/RPC deadlocks), or process exits/crashes; optionally stamps the Flight Recorder and returns a unified observe_workspace diff with @e1..@eN refs on wake.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pids": { "type": "array", "items": { "type": "integer" } },
                    "process_names": { "type": "array", "items": { "type": "string" } },
                    "title_patterns": { "type": "array", "items": { "type": "string" } },
                    "authorized_only": { "type": "boolean", "default": true },
                    "initial_actions": { "type": "array", "items": { "type": "object" } },
                    "wake_on_new_window": { "type": "boolean", "default": true },
                    "wake_on_window_close": { "type": "boolean", "default": true },
                    "wake_on_hang": { "type": "boolean", "default": true },
                    "wake_on_process_exit": { "type": "boolean", "default": true },
                    "wake_on_title_contains": { "type": "array", "items": { "type": "string" } },
                    "bookmark_flight_recorder": { "type": "boolean", "default": true },
                    "observe_on_wake": { "type": "boolean", "default": true },
                    "max_wait_ms": { "type": "integer", "default": 12000, "description": "Hard wall-clock timeout in ms (100..300000)." },
                    "poll_interval_ms": { "type": "integer", "default": 40 },
                    "idle_wake_ms": { "type": "integer", "description": "Optional inactivity guard in ms (100..300000)." }
                }
            }
        },
        {
            "name": "benchmark",
            "description": "Run live microsecond latency benchmarks on this machine (DXGI poll, ROI capture, JPEG/PNG encode, SoM overlay, UIA tree, OCR, parallel observe, and optional closed-loop Win32 test target).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "iterations": { "type": "integer", "default": 15 },
                    "closed_loop": { "type": "boolean", "default": false }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_watch_schema_exposes_uia_and_post_wake_controls() {
        let defs = tool_definitions();
        let tools = defs.as_array().expect("tool_definitions returns JSON array");
        let watch = tools
            .iter()
            .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("watch"))
            .expect("watch tool present");
        let props = watch["inputSchema"]["properties"]
            .as_object()
            .expect("watch properties object");
        for key in [
            "uia_value_source",
            "post_wake_on_contains",
            "post_wake_urgent_on_contains",
            "post_wake_count",
            "skip_actions_on_backlog_wake",
            "post_wake_ignore_echo",
            "max_wait_ms",
            "idle_wake_ms",
        ] {
            assert!(props.contains_key(key), "missing MCP watch property: {key}");
        }
    }
}
