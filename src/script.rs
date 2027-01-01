use crate::dpi::precise_sleep;
use crate::engine::CubitEngine;
use crate::introspect::ocr::find_ocr_text_rect;
use crate::introspect::windows::{
    fast_foreground_hwnd_pid, get_foreground_window, is_window_minimized, is_window_responsive,
    list_windows,
};
use crate::types::{
    Action, ActionOutcome, AxFormat, ElementSelector, ObserveOptions, ObserveResult, ObserveTarget,
    Rect, SettleOptions, elapsed_us,
};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScriptCondition {
    WindowFocused {
        #[serde(default)]
        hwnd: Option<u64>,
        #[serde(default)]
        title_contains: Option<String>,
        #[serde(default)]
        pid: Option<u32>,
    },
    WindowExists {
        #[serde(default)]
        title_contains: Option<String>,
        #[serde(default)]
        process_name: Option<String>,
        #[serde(default)]
        pid: Option<u32>,
    },
    WindowMinimized {
        hwnd: u64,
    },
    WindowResponsive {
        hwnd: u64,
        #[serde(default = "default_resp_timeout")]
        timeout_ms: u32,
    },
    ElementExists {
        selector: ElementSelector,
    },
    ElementState {
        selector: ElementSelector,
        #[serde(default)]
        expected_toggle: Option<String>,
        #[serde(default)]
        expected_value_contains: Option<String>,
        #[serde(default)]
        expected_value_exact: Option<String>,
        #[serde(default)]
        expected_value_int: Option<i64>,
        #[serde(default)]
        expected_value_min: Option<i64>,
        #[serde(default)]
        expected_value_max: Option<i64>,
        #[serde(default)]
        expected_selected: Option<bool>,
        #[serde(default)]
        expected_focused: Option<bool>,
    },
    PixelMatches {
        x: i32,
        y: i32,
        r: u8,
        g: u8,
        b: u8,
        #[serde(default = "default_tol")]
        tolerance: u8,
    },
    OcrContains {
        text: String,
        #[serde(default)]
        region: Option<Rect>,
    },
    All {
        conditions: Vec<ScriptCondition>,
    },
    Any {
        conditions: Vec<ScriptCondition>,
    },
    Not {
        inner: Box<ScriptCondition>,
    },
}

fn default_tol() -> u8 {
    12
}
fn default_resp_timeout() -> u32 {
    25
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum ScriptStep {
    /// Execute a single standard Cubit action (mouse, keyboard, KeyScript, EnsureFocus, UIA, OCR click, WaitFor).
    Do {
        #[serde(flatten)]
        action: Action,
    },
    /// Assert a live UI condition; aborts script immediately with diagnostics if false.
    Assert {
        condition: ScriptCondition,
        #[serde(default)]
        message: Option<String>,
    },
    /// Local sub-millisecond conditional branch (eliminates LLM round-trips for popups/modals/dynamic state).
    If {
        condition: ScriptCondition,
        then_steps: Vec<ScriptStep>,
        #[serde(default)]
        else_steps: Vec<ScriptStep>,
    },
    /// Local high-frequency loop repeating `steps` until `until` holds or `max_iters` is reached.
    RepeatUntil {
        steps: Vec<ScriptStep>,
        until: ScriptCondition,
        #[serde(default = "default_max_iters")]
        max_iters: u32,
        #[serde(default)]
        delay_ms: u64,
    },
    /// Capture a mid-script diagnostic checkpoint snapshot.
    Checkpoint {
        label: String,
        #[serde(default)]
        include_image: bool,
    },
}

fn default_max_iters() -> u32 {
    12
}

/// Declarative reactive interrupt handler: evaluated automatically before each step and on step
/// failure so asynchronous popups, focus theft, or window minimization recover locally in milliseconds
/// without aborting the script or burning an LLM turn!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterruptRule {
    pub name: String,
    pub condition: ScriptCondition,
    pub recovery_steps: Vec<ScriptStep>,
    #[serde(default = "default_true_script")]
    pub retry_interrupted: bool,
    #[serde(default = "default_max_triggers")]
    pub max_triggers: u32,
}

fn default_true_script() -> bool {
    true
}
fn default_max_triggers() -> u32 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptRequest {
    pub steps: Vec<ScriptStep>,
    /// Optional declarative interrupt handlers triggered asynchronously if OS/GUI state mutates mid-script.
    #[serde(default)]
    pub interrupt_handlers: Vec<InterruptRule>,
    /// Hard upper time limit for the entire script so it can NEVER stall or hang.
    #[serde(default = "default_script_timeout")]
    pub max_total_ms: u64,
    /// Optional final settle before final observation.
    #[serde(default)]
    pub final_settle: Option<SettleOptions>,
    /// Optional final observation returned at script completion.
    #[serde(default)]
    pub final_observe: Option<ObserveOptions>,
}

fn default_script_timeout() -> u64 {
    10_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptTraceEntry {
    pub depth: u32,
    pub label: String,
    pub ok: bool,
    pub elapsed_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptResult {
    pub ok: bool,
    pub steps_executed: usize,
    pub interrupts_handled: u32,
    pub user_takeover_aborted: bool,
    pub elapsed_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub trace: Vec<ScriptTraceEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub checkpoints: Vec<(String, ObserveResult)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_observation: Option<ObserveResult>,
}

struct ExecCtx<'a> {
    deadline: Instant,
    steps_executed: usize,
    interrupts_handled: u32,
    interrupt_handlers: &'a [InterruptRule],
    trigger_counts: Vec<u32>,
    in_interrupt: bool,
    trace: Vec<ScriptTraceEntry>,
    checkpoints: Vec<(String, ObserveResult)>,
}

/// Evaluates a `ScriptCondition` locally in Rust (typically <0.5ms for Win32/pixel checks).
pub fn eval_condition(engine: &CubitEngine, cond: &ScriptCondition) -> bool {
    match cond {
        ScriptCondition::WindowFocused {
            hwnd,
            title_contains,
            pid,
        } => {
            if title_contains.is_none() {
                let Some((fg_h, fg_p)) = fast_foreground_hwnd_pid() else {
                    return false;
                };
                let h_ok = hwnd.map(|h| fg_h == h).unwrap_or(true);
                let p_ok = pid.map(|p| fg_p == p).unwrap_or(true);
                return h_ok && p_ok;
            }
            let Some(fg) = get_foreground_window() else {
                return false;
            };
            let h_ok = hwnd.map(|h| fg.hwnd == h).unwrap_or(true);
            let p_ok = pid.map(|p| fg.pid == p).unwrap_or(true);
            let t_ok = title_contains
                .as_ref()
                .map(|q| fg.title.to_ascii_lowercase().contains(&q.to_ascii_lowercase()))
                .unwrap_or(true);
            h_ok && p_ok && t_ok
        }
        ScriptCondition::WindowMinimized { hwnd } => is_window_minimized(*hwnd),
        ScriptCondition::WindowResponsive { hwnd, timeout_ms } => {
            is_window_responsive(*hwnd, *timeout_ms)
        }
        ScriptCondition::WindowExists {
            title_contains,
            process_name,
            pid,
        } => {
            let tq = title_contains.as_ref().map(|s| s.to_ascii_lowercase());
            let pq = process_name.as_ref().map(|s| s.to_ascii_lowercase());
            list_windows().into_iter().any(|w| {
                let pid_ok = pid.map(|p| w.pid == p).unwrap_or(true);
                let t_ok = tq
                    .as_ref()
                    .map(|q| w.title.to_ascii_lowercase().contains(q))
                    .unwrap_or(true);
                let p_ok = pq
                    .as_ref()
                    .map(|q| w.process_name.to_ascii_lowercase().contains(q))
                    .unwrap_or(true);
                pid_ok && t_ok && p_ok
            })
        }
        ScriptCondition::ElementExists { selector } => {
            engine.find_element_by_selector(selector).ok().flatten().is_some()
        }
        ScriptCondition::ElementState {
            selector,
            expected_toggle,
            expected_value_contains,
            expected_value_exact,
            expected_value_int,
            expected_value_min,
            expected_value_max,
            expected_selected,
            expected_focused,
        } => {
            let Some(node) = engine.find_element_by_selector(selector).ok().flatten() else {
                return false;
            };
            let t_ok = expected_toggle
                .as_ref()
                .map(|et| {
                    node.toggle_state
                        .as_ref()
                        .map(|t| t.eq_ignore_ascii_case(et))
                        .unwrap_or(false)
                })
                .unwrap_or(true);
            let vc_ok = expected_value_contains
                .as_ref()
                .map(|ev| {
                    node.value
                        .as_ref()
                        .map(|v| v.to_ascii_lowercase().contains(&ev.to_ascii_lowercase()))
                        .unwrap_or(false)
                })
                .unwrap_or(true);
            let ve_ok = expected_value_exact
                .as_ref()
                .map(|ev| {
                    node.value
                        .as_ref()
                        .map(|v| v.trim() == ev.trim())
                        .unwrap_or(false)
                })
                .unwrap_or(true);
            let parsed_num = node
                .value
                .as_ref()
                .and_then(|v| v.trim().parse::<i64>().ok());
            let vi_ok = expected_value_int
                .map(|ei| parsed_num == Some(ei))
                .unwrap_or(true);
            let vmin_ok = expected_value_min
                .map(|lo| parsed_num.map(|n| n >= lo).unwrap_or(false))
                .unwrap_or(true);
            let vmax_ok = expected_value_max
                .map(|hi| parsed_num.map(|n| n <= hi).unwrap_or(false))
                .unwrap_or(true);
            let s_ok = expected_selected
                .map(|es| node.is_selected == Some(es))
                .unwrap_or(true);
            let f_ok = expected_focused
                .map(|ef| node.has_focus == ef)
                .unwrap_or(true);
            t_ok && vc_ok && ve_ok && vi_ok && vmin_ok && vmax_ok && s_ok && f_ok
        }
        ScriptCondition::PixelMatches {
            x,
            y,
            r,
            g,
            b,
            tolerance,
        } => {
            let Ok(p) = engine.probe_pixel(*x, *y) else {
                return false;
            };
            let tol = *tolerance as i16;
            (p.r as i16 - *r as i16).abs() <= tol
                && (p.g as i16 - *g as i16).abs() <= tol
                && (p.b as i16 - *b as i16).abs() <= tol
        }
        ScriptCondition::OcrContains { text, region } => {
            let target = match region {
                Some(r) => ObserveTarget::Rect { rect: *r },
                None => ObserveTarget::Foreground,
            };
            engine
                .ocr_target(&target, false)
                .ok()
                .and_then(|o| find_ocr_text_rect(&o, text))
                .is_some()
        }
        ScriptCondition::All { conditions } => conditions.iter().all(|c| eval_condition(engine, c)),
        ScriptCondition::Any { conditions } => conditions.iter().any(|c| eval_condition(engine, c)),
        ScriptCondition::Not { inner } => !eval_condition(engine, inner),
    }
}

/// Runs a multi-step local interwoven script with focus validation, live selectors,
/// conditional branching, loops, checkpoints, and a strict wall-clock watchdog.
pub fn run_script(engine: &CubitEngine, req: &ScriptRequest) -> Result<ScriptResult> {
    let start = Instant::now();
    let deadline = start + Duration::from_millis(req.max_total_ms.clamp(50, 60_000));
    let mut ctx = ExecCtx {
        deadline,
        steps_executed: 0,
        interrupts_handled: 0,
        interrupt_handlers: &req.interrupt_handlers,
        trigger_counts: vec![0; req.interrupt_handlers.len()],
        in_interrupt: false,
        trace: Vec::with_capacity(req.steps.len() * 2),
        checkpoints: Vec::new(),
    };

    let pre_event_seq = engine.events.current_seq();
    let run_res = exec_block(engine, &req.steps, 0, &mut ctx);
    if run_res.is_err() {
        // Safety guarantee: release any held mouse buttons or modifier keys on abort/error/takeover!
        engine.input.release_all_held_inputs();
    }

    if let Some(settle) = &req.final_settle {
        if settle.enabled {
            let _ = engine.wait_until_settled(None, pre_event_seq, settle);
        }
    }

    let final_observation = match &req.final_observe {
        Some(obs_opts) => engine.observe(obs_opts).ok(),
        None => None,
    };

    match run_res {
        Ok(()) => Ok(ScriptResult {
            ok: true,
            steps_executed: ctx.steps_executed,
            interrupts_handled: ctx.interrupts_handled,
            user_takeover_aborted: false,
            elapsed_us: elapsed_us(start),
            error: None,
            trace: ctx.trace,
            checkpoints: ctx.checkpoints,
            final_observation,
        }),
        Err(e) => {
            let msg = e.to_string();
            let user_takeover_aborted = msg.contains("USER_TAKEOVER_DETECTED");
            Ok(ScriptResult {
                ok: false,
                steps_executed: ctx.steps_executed,
                interrupts_handled: ctx.interrupts_handled,
                user_takeover_aborted,
                elapsed_us: elapsed_us(start),
                error: Some(msg),
                trace: ctx.trace,
                checkpoints: ctx.checkpoints,
                final_observation,
            })
        }
    }
}

/// Checks declarative `interrupt_handlers` and runs matching recovery steps cleanly.
/// Returns `Ok(true)` if at least one interrupt fired and recovered.
fn check_and_handle_interrupts(
    engine: &CubitEngine,
    depth: u32,
    ctx: &mut ExecCtx<'_>,
) -> Result<bool> {
    if ctx.in_interrupt || ctx.interrupt_handlers.is_empty() {
        return Ok(false);
    }
    let mut handled_any = false;
    // Allow up to 4 cascading interrupts (e.g., modal spawns another modal or minimize + popup).
    for _ in 0..4 {
        let mut fired_idx = None;
        for (i, rule) in ctx.interrupt_handlers.iter().enumerate() {
            if ctx.trigger_counts[i] >= rule.max_triggers {
                continue;
            }
            if eval_condition(engine, &rule.condition) {
                fired_idx = Some(i);
                break;
            }
        }
        let Some(i) = fired_idx else {
            break;
        };
        let rule = &ctx.interrupt_handlers[i];
        ctx.trigger_counts[i] += 1;
        ctx.interrupts_handled += 1;
        handled_any = true;

        let t0 = Instant::now();
        ctx.in_interrupt = true;
        let rec_res = exec_block(engine, &rule.recovery_steps, depth + 1, ctx);
        ctx.in_interrupt = false;

        ctx.trace.push(ScriptTraceEntry {
            depth,
            label: format!("interrupt:{}", rule.name),
            ok: rec_res.is_ok(),
            elapsed_us: elapsed_us(t0),
            detail: rec_res.as_ref().err().map(|e| e.to_string()),
        });
        rec_res?;
    }
    Ok(handled_any)
}

fn exec_block(
    engine: &CubitEngine,
    steps: &[ScriptStep],
    depth: u32,
    ctx: &mut ExecCtx<'_>,
) -> Result<()> {
    if depth > 8 {
        return Err(anyhow!("Script nesting depth limit (8) exceeded"));
    }
    for step in steps {
        if Instant::now() >= ctx.deadline {
            return Err(anyhow!("Script exceeded max_total_ms watchdog timeout"));
        }
        // Check human mouse takeover before every step so we yield instantly!
        engine.input.check_user_takeover()?;
        // Proactively handle any asynchronous popup/minimize before executing the step!
        let _ = check_and_handle_interrupts(engine, depth, ctx)?;

        ctx.steps_executed += 1;
        let t0 = Instant::now();

        match step {
            ScriptStep::Do { action } => {
                // Allow reactive retry if an asynchronous interrupt hijacked the step mid-execution.
                let mut attempts = 0u32;
                loop {
                    attempts += 1;
                    let outcomes: Vec<ActionOutcome> =
                        engine.execute_actions(std::slice::from_ref(action));
                    let out = outcomes.into_iter().next().unwrap();
                    let ok = out.ok;
                    let detail = out.note.clone();
                    if ok {
                        ctx.trace.push(ScriptTraceEntry {
                            depth,
                            label: out.action,
                            ok: true,
                            elapsed_us: out.elapsed_us,
                            detail,
                        });
                        break;
                    }
                    // Never retry if the human grabbed the mouse or kill-switch tripped!
                    let is_user_abort = detail
                        .as_deref()
                        .map(|d| d.contains("USER_TAKEOVER_DETECTED") || d.contains("kill-switch"))
                        .unwrap_or(false);
                    if !is_user_abort && attempts <= 3 {
                        if check_and_handle_interrupts(engine, depth, ctx)? {
                            continue;
                        }
                    }
                    ctx.trace.push(ScriptTraceEntry {
                        depth,
                        label: out.action,
                        ok: false,
                        elapsed_us: out.elapsed_us,
                        detail: detail.clone(),
                    });
                    return Err(anyhow!(
                        "{}",
                        detail.unwrap_or_else(|| "Action failed".into())
                    ));
                }
            }
            ScriptStep::Assert { condition, message } => {
                let passed = eval_condition(engine, condition);
                ctx.trace.push(ScriptTraceEntry {
                    depth,
                    label: "assert".into(),
                    ok: passed,
                    elapsed_us: elapsed_us(t0),
                    detail: if passed {
                        None
                    } else {
                        Some(message.clone().unwrap_or_else(|| format!("Condition failed: {:?}", condition)))
                    },
                });
                if !passed {
                    return Err(anyhow!(
                        "Assertion failed: {}",
                        message.as_deref().unwrap_or("condition evaluated false")
                    ));
                }
            }
            ScriptStep::If {
                condition,
                then_steps,
                else_steps,
            } => {
                let cond_true = eval_condition(engine, condition);
                ctx.trace.push(ScriptTraceEntry {
                    depth,
                    label: "if".into(),
                    ok: true,
                    elapsed_us: elapsed_us(t0),
                    detail: Some(if cond_true { "branch=then".into() } else { "branch=else".into() }),
                });
                if cond_true {
                    exec_block(engine, then_steps, depth + 1, ctx)?;
                } else if !else_steps.is_empty() {
                    exec_block(engine, else_steps, depth + 1, ctx)?;
                }
            }
            ScriptStep::RepeatUntil {
                steps: body,
                until,
                max_iters,
                delay_ms,
            } => {
                let cap = (*max_iters).clamp(1, 200);
                let mut satisfied = false;
                let mut last_body_err: Option<String> = None;
                let mut effective_iters = 0u32;
                let mut interrupt_retries = 0u32;
                let max_interrupt_retries = 4u32;
                while effective_iters < cap {
                    if Instant::now() >= ctx.deadline {
                        return Err(anyhow!("Script repeat_until exceeded watchdog timeout"));
                    }
                    let _ = check_and_handle_interrupts(engine, depth, ctx)?;
                    if eval_condition(engine, until) {
                        satisfied = true;
                        ctx.trace.push(ScriptTraceEntry {
                            depth,
                            label: "repeat_until".into(),
                            ok: true,
                            elapsed_us: elapsed_us(t0),
                            detail: Some(format!("satisfied after {effective_iters} iterations")),
                        });
                        break;
                    }
                    let interrupts_before = ctx.interrupts_handled;
                    let body_res = exec_block(engine, body, depth + 1, ctx);
                    if let Err(e) = body_res {
                        let msg = e.to_string();
                        let fatal_safety = msg.contains("USER_TAKEOVER_DETECTED")
                            || msg.contains("kill-switch")
                            || msg.contains("Unauthorized window")
                            || msg.contains("Authorization blocked")
                            || msg.contains("Safety abort");
                        if fatal_safety {
                            return Err(e);
                        }
                        last_body_err = Some(msg);
                    }
                    let _ = check_and_handle_interrupts(engine, depth, ctx)?;
                    // Do not penalize iteration budget when an async OS interrupt hijacked the body.
                    if ctx.interrupts_handled > interrupts_before
                        && interrupt_retries < max_interrupt_retries
                    {
                        interrupt_retries += 1;
                    } else {
                        effective_iters += 1;
                    }
                    if *delay_ms > 0 {
                        precise_sleep(Duration::from_millis(*delay_ms));
                    }
                }
                if !satisfied && eval_condition(engine, until) {
                    satisfied = true;
                    ctx.trace.push(ScriptTraceEntry {
                        depth,
                        label: "repeat_until".into(),
                        ok: true,
                        elapsed_us: elapsed_us(t0),
                        detail: Some(format!("satisfied after {effective_iters} iterations")),
                    });
                }
                if !satisfied {
                    let cond_summary = summarize_condition(until);
                    let err_msg = format!(
                        "repeat_until ({cond_summary}) not satisfied within {cap} iterations{}",
                        last_body_err
                            .map(|e| format!(" (last body error: {e})"))
                            .unwrap_or_default()
                    );
                    ctx.trace.push(ScriptTraceEntry {
                        depth,
                        label: "repeat_until".into(),
                        ok: false,
                        elapsed_us: elapsed_us(t0),
                        detail: Some(err_msg.clone()),
                    });
                    return Err(anyhow!(err_msg));
                }
            }
            ScriptStep::Checkpoint {
                label,
                include_image,
            } => {
                let obs = engine.observe(&ObserveOptions {
                    include_image: *include_image,
                    ax_format: AxFormat::Digest,
                    auto_ocr_fallback: false,
                    ..Default::default()
                })?;
                ctx.trace.push(ScriptTraceEntry {
                    depth,
                    label: format!("checkpoint:{label}"),
                    ok: true,
                    elapsed_us: elapsed_us(t0),
                    detail: Some(format!("seq={}", obs.frame_seq)),
                });
                ctx.checkpoints.push((label.clone(), obs));
            }
        }
    }
    Ok(())
}

fn summarize_condition(cond: &ScriptCondition) -> String {
    match cond {
        ScriptCondition::WindowFocused {
            hwnd,
            title_contains,
            pid,
        } => format!(
            "window_focused(hwnd={hwnd:?}, title={title_contains:?}, pid={pid:?})"
        ),
        ScriptCondition::WindowExists {
            title_contains,
            process_name,
            pid,
        } => format!(
            "window_exists(title={title_contains:?}, proc={process_name:?}, pid={pid:?})"
        ),
        ScriptCondition::WindowMinimized { hwnd } => format!("window_minimized(0x{hwnd:X})"),
        ScriptCondition::WindowResponsive { hwnd, .. } => {
            format!("window_responsive(0x{hwnd:X})")
        }
        ScriptCondition::ElementExists { selector } => format!(
            "element_exists(type={:?}, name={:?}, contains={:?})",
            selector.control_type, selector.name_exact, selector.name_contains
        ),
        ScriptCondition::ElementState {
            selector,
            expected_toggle,
            expected_value_contains,
            expected_value_exact,
            expected_value_int,
            ..
        } => format!(
            "element_state(type={:?}, name={:?}, toggle={expected_toggle:?}, val_contains={expected_value_contains:?}, val_exact={expected_value_exact:?}, val_int={expected_value_int:?})",
            selector.control_type, selector.name_exact
        ),
        ScriptCondition::PixelMatches { x, y, r, g, b, .. } => {
            format!("pixel_matches({x},{y} #{r:02X}{g:02X}{b:02X})")
        }
        ScriptCondition::OcrContains { text, .. } => format!("ocr_contains(\"{text}\")"),
        ScriptCondition::All { conditions } => format!("all({})", conditions.len()),
        ScriptCondition::Any { conditions } => format!("any({})", conditions.len()),
        ScriptCondition::Not { inner } => format!("not({})", summarize_condition(inner)),
    }
}
