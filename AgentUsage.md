# Cubit Agent Usage Guide

This guide is written for AI agents operating Windows desktop applications through Cubit. Following these patterns keeps action-loop latency in the low milliseconds, prevents focus theft, avoids stale-backlog race conditions, and minimizes unnecessary LLM round-trips.

## 1. Always Prefer the Persistent MCP Server (`cubit mcp`)

Spawned CLI calls pay per-invocation shell and process startup overhead (often 3 to 4 seconds on Windows PowerShell) even when Cubit finishes in under 1 ms.

- **Use `cubit mcp` whenever your harness supports MCP.** It keeps `CubitEngine`, DXGI surfaces, UIA COM/pattern caches, and guardrails hot in-process for ~1 to 5 ms tool round-trips.
- **Fallback (no MCP):** Start one persistent Named Pipe daemon (`cubit daemon --pipe \\.\pipe\cubit_session --hwnds <HWND> --lock-guardrails`) and pass `--pipe \\.\pipe\cubit_session` on every CLI call. Never run `--standalone` inside an interactive loop.

Example MCP configuration (`mcp_config.json`):

```json
{
  "mcpServers": {
    "cubit": {
      "command": "cubit.exe",
      "args": ["mcp"]
    }
  }
}
```

For hard process or window isolation, pass startup guardrail flags directly in `args`:

```json
{
  "mcpServers": {
    "cubit": {
      "command": "cubit.exe",
      "args": [
        "mcp",
        "--titles", "MyTargetApp",
        "--lock-guardrails"
      ]
    }
  }
}
```

## 2. Lock Guardrails Before Mutating State

1. Call `list_windows` (or `cubit windows`) to identify the exact target `hwnd` or `pid`.
2. Call `set_guardrails` with `require_authorization: true` and an explicit allowlist (`authorized_hwnds`, `authorized_pids`, or `authorized_title_patterns`), plus `strict_observe: true` and `block_os_shortcuts: true` when isolating a single target window.
3. For irreversible isolation for the lifetime of a server/daemon process, start with `--lock-guardrails` (implies `--require-auth --block-os-shortcuts --strict-observe` and rejects any subsequent `set_guardrails` RPCs).
4. Always pass an explicit `target` (`{"hwnd": 123456}` in MCP or `--target hwnd:123456` in CLI) so Cubit never falls back to whatever window happens to be in the foreground.

## 3. Pick the Right Primitive for the Task

| Situation | Best Tool | Why |
| --- | --- | --- |
| Discover controls or read initial screen state | `observe` (`ax_format: "compact"`, then `"diff"` on consecutive turns) | Returns `@e1..@eN` refs, DWM bounds, and cursor/hang diagnostics in one call. |
| Single UI action + immediate settled result | `step` | Executes actions, waits for event-driven settlement (or `stop_on_ocr_contains`), and observes in one round-trip. |
| Multi-step deterministic UI workflow (forms, dialogs, sliders, drags, popups) | `run_script` | Runs locally in Rust with `If`, `RepeatUntil`, `ElementState`, and `interrupt_handlers` with zero LLM round-trips. |
| Streaming text, terminals, build/test logs, or reactive real-time loops | `watch` (with `uia_value_source` if available, else `ocr_crop_norm`) | Sleeps at ~0% CPU until a wake pattern matches, and fires sub-15 ms local `reflex_rules` without waking the LLM. |
| Multi-process / multi-window apps (IDE + host + child WebView2) | `observe_workspace` / `step_workspace` / `watch_workspace` | Unified `@e1..@eN` namespace, cross-process `CAUSAL_DELTAS`, and ~3 us OS process forensics. |
| Diagnosing intermittent visual glitches or crashes | `flight_recorder` (`start` then `dump`) | Zero-idle-overhead dirty-rect ring buffer that replays the last N frames retroactively. |

## 4. Background-Safe, Zero-Focus-Theft Automation

When the target application exposes UIA `ValuePattern` or `InvokePattern` (native Win32, WPF, WinUI, Electron, or custom UIA providers):

- **Prefer `UiaSetValue` and `UiaInvoke` over hardware clicks/typing.** They execute directly against the target window in the background (~0.5 to 25 ms) without stealing foreground focus or flashing the display.
- **Target by `AutomationId` or element name substring when possible** (for example, `"App.CommandInput"` instead of a transient `@eN` ref). Cubit resolves `@eN` refs strictly within their snapshot generation so stale refs never alias onto unrelated or read-only controls, and retries name/AutomationId lookups automatically if a COM handle goes stale.
- **Single-call submit:** Append `\n` to `UiaSetValue` (or use `--set-line "<ref>=<text>"` on the CLI) when the target control submits on newline.

## 5. High-Efficiency Streaming with `watch`

For streaming logs, terminals, or reactive loops, `watch` is far faster and cheaper than repeated `observe` / `step` polling.

### Prefer Event-Driven `uia_value_source` Over OCR
If the app exposes a readable `ValuePattern` output control (by `AutomationId`, name, or `@eN`), set `uia_value_source` (`--uia-value`). Cubit subscribes to `UIA_ValueValuePropertyId` notifications and diffs exact rolling-buffer lines in ~0.2 to 0.4 ms with zero pixel capture and zero OCR.

If the app is owner-drawn or has no UIA value node, omit `uia_value_source` and pass a DPI/resize-invariant `ocr_crop_norm: [x, y, w, h]` so Cubit runs zero-alloc DXGI ROI hashing and differential strip OCR only on dirty frames.

### Separate Urgent Backlog Wakes from Post-Action Wakes
Cubit tracks the last seen line buffer per `(hwnd, node)` across turns so events arriving during LLM thinking time are never lost:

- **`wake_on_contains` (`--wake`):** Evaluated on **both** inter-turn backlog and post-action lines; wakes immediately on match #1. Use this for urgent external events (alerts, errors, teammate messages, crashes).
- **`skip_actions_on_backlog_wake: true` (`--skip-actions-on-backlog-wake`):** If an urgent `wake_on_contains` pattern already arrived in the inter-turn backlog before `initial_actions` run, Cubit returns the backlog immediately **without** executing potentially stale queued `initial_actions`.
- **`post_wake_on_contains` (`--post-wake`) + `post_wake_count` (`--post-wake-count`):** Counted **only** on lines arriving *after* `initial_actions` complete (or against backlog when `initial_actions` is empty). Ideal for waiting for `N` prompt/completion lines after a batched command.
- **`post_wake_ignore_echo: true` (`--post-wake-ignore-echo`):** Excludes lines containing the submitted `initial_actions` text when counting `post_wake_on_contains` matches, so terminal echo lines (`Prompt> cmd`) do not cause off-by-one early wakes.
- **`post_wake_urgent_on_contains` (`--post-wake-any`):** Wakes immediately on match #1 (ignoring `post_wake_count`) strictly on post-action lines. Ideal for post-action error, blocked-path, or pager lines that should interrupt a multi-step batch without ever false-waking on stale backlog from an earlier turn.
- **`idle_wake_ms` + `min_wait_ms`:** Sets an inactivity guard so variable-length outputs settle and return cleanly (for example, `min_wait_ms: 200`, `idle_wake_ms: 450`) instead of waiting until `max_wait_ms`.
- **Avoid `reset_baseline: true` (`--fresh`) in multi-turn reactive loops:** Only use it when you intentionally want to discard everything that happened between turns.

### Offload Time-Critical Reactions to Local `reflex_rules`
Use `reflex_rules` for reactions that must fire in <15 ms without paying an LLM round-trip:

- **Stopping reflexes (`stop_after: true`):** Emergency abort/recovery rules; always evaluated first and return control to the agent immediately after firing.
- **Continuous reflexes (`stop_after: false`):** Maintenance or cooldown-driven actions that fire in-place while `watch` keeps running. Combine with `cooldown_ms`, `max_triggers`, and stateful suppression (`suppress_on_contains`, `suppress_ms`, `unsuppress_on_contains`) to avoid spamming actions while a condition is active.
- **Same-frame precedence:** Stopping reflexes > `wake_on_contains` > `post_wake_urgent_on_contains` > counted `post_wake_on_contains` > continuous reflexes. An obsolete continuous reflex never fires on a frame that already triggered a wake or stop.
- **Long waits:** `max_wait_ms` and `idle_wake_ms` support up to `300000` ms (5 minutes) so long builds, test suites, or automated sequences finish in one call.

### Reusable CLI Presets (`--rules-file`)
When using the CLI, put shared watch settings in a JSON file and merge per-call flags on top:

```json
{
  "uia_value": "App.Output",
  "wake": ["ALERT:", "FATAL:"],
  "post_wake_urgent": ["ERROR:", "[press enter]"],
  "post_wake": ["Ready>"],
  "skip_actions_on_backlog_wake": true,
  "post_wake_ignore_echo": true,
  "rules": [
    "abort_critical:CRITICAL FAILURE=>App.Input+=cancel",
    "retry_ready:continue:2000:ready for next step=>App.Input+=next"
  ],
  "rule_suppress": [
    "retry_ready:15000:rate limited"
  ],
  "rule_unsuppress": [
    "retry_ready:rate limit cleared"
  ],
  "max_wait_ms": 60000,
  "min_wait_ms": 200,
  "idle_wake_ms": 450,
  "post_match_ms": 80
}
```

## 6. Common Pitfalls to Avoid

1. **Spawning CLI commands in a tight loop when MCP is available:** Every PowerShell invocation adds seconds of overhead. Use `cubit mcp`.
2. **Putting transient error strings in `wake_on_contains` instead of `post_wake_urgent_on_contains`:** Trailing error lines from the previous turn will sit in backlog and immediately wake the next turn.
3. **Blindly automating irreversible actions in `reflex_rules`:** Reserve local reflexes for safe, well-bounded reactions (cooldown-ready triggers, emergency aborts, retryable maintenance). Leave ambiguous decisions to `wake_on_contains` so the agent inspects context first.
4. **Polling in a tight loop without `watch` or `wait_for`:** Let Cubit sleep on DXGI dirty rects or UIA `ValueChanged` events instead of burning turns and tokens polling static screens.
5. **Omitting `target`:** Always specify an explicit `hwnd`, `pid`, or `title` target so background window changes cannot redirect actions to the wrong window.
