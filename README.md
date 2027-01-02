# Cubit

[![Latest release](https://img.shields.io/github/v/release/WilliamSmithEdward/Cubit)](https://github.com/WilliamSmithEdward/Cubit/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/WilliamSmithEdward/Cubit/total)](https://github.com/WilliamSmithEdward/Cubit/releases)
[![CI](https://github.com/WilliamSmithEdward/Cubit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WilliamSmithEdward/Cubit/actions/workflows/ci.yml)
[![Security](https://github.com/WilliamSmithEdward/Cubit/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/WilliamSmithEdward/Cubit/actions/workflows/security.yml)
[![Malware scan](https://github.com/WilliamSmithEdward/Cubit/actions/workflows/malware-scan.yml/badge.svg?branch=main)](https://github.com/WilliamSmithEdward/Cubit/actions/workflows/malware-scan.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/WilliamSmithEdward/Cubit/badge)](https://scorecard.dev/viewer/?uri=github.com/WilliamSmithEdward/Cubit)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/WilliamSmithEdward/Cubit/blob/main/LICENSE)

Ultra-low-latency Windows screen introspection, scripted execution, and input automation engine in Rust, designed specifically for AI agents.

## Why Cubit

Conventional GUI automation pipelines stall agents through cold process starts, slow cross-process COM UIA round-trips, full-desktop CPU screenshots, bloated PNG payloads, blind `sleep()` delays, and fragile coordinate guessing. Cubit eliminates each bottleneck:

- **Warm GPU Desktop Duplication (`IDXGIOutputDuplication` + D3D11) & Persistent Zero-`GetDIBits` `CreateDIBSection`:** Keeps a persistent VRAM desktop cache, drains queued DWM presents to avoid stale frames, uses hardware `GetFrameDirtyRects` for zero-CPU-copy change detection, and transfers only the requested ROI via `CopySubresourceRegion` into an uninitialized readback buffer (including direct GPU-ROI capture on `--no-image --ocr-crop` paths, ~1.3-3.1 ms on 150%-DPI windows). Automatically detects occluded target windows and switches to `PrintWindow(PW_RENDERFULLCONTENT)` backed by a persistent top-down 32-bit BGRA `CreateDIBSection` with zero-allocation in-place ROI settlement hashing and single-copy settled frame reuse.
- **Two-Tier Hybrid Introspection + Embedded WebView2/Monaco Island Splicing (`win32_fast` + `uia_island`):**
  - **Tier 0 (`win32_fast`):** Native Win32 `EnumChildWindows` with zero-allocation stack class classification, kernel `GetWindowTextW` / stack-buffered `SendMessageTimeoutW(SMTO_ABORTIFHUNG)`, true ancestor-chain scroll-viewport clipping, sub-item extraction (`ListBox` `ListItem`, `SysTabControl32` `TabItem`, `Slider` ranges), and automatic transient popup detection (`#32768` native context menus via `MN_GETHMENU` + `GetMenuItemRect`, dropped-down `ComboLBox` lists, and `tooltips_class32` hover tooltips). Introspects 80+ native controls in **~0.7-1.6 ms** (30x-50x faster than COM UIA) and resolves live `@eN` rects in ~2 microseconds.
  - **Dual-Surface Sibling Z-Order Occlusion & Direct `Chrome_RenderWidgetHostHWND` / Office Island Splicing (`win32_fast+uia_island`):** When a native Win32 host window (such as the Office VBA Editor `VBE`) embeds a composited child overlay (`XlideEditorOverlay` -> `Chrome_RenderWidgetHostHWND`, Excel's `NetUIHWND` Ribbon, or `MsoCommandBar` toolbars), Cubit culls covered lower-Z native sibling controls underneath the overlay so phantom occluded `@eN` targets are never emitted, bypasses slow legacy outer-frame MSAA bridges by jumping straight into `Chrome_RenderWidgetHostHWND` (~10 ms for 140+ live Monaco DOM controls), inherits `root_hwnd` on `NativeWindowHandle == 0` DOM nodes for zero-focus-theft background UIA automation, and filters offscreen-parked ghost palettes (`-20000,-20000`).
  - **Sub-25ms Deadlocked UI-Thread Detection & Zero-Message Kernel-Only Mode (`win32_fast(pump_blocked)`):** Probes `WM_NULL` in 25ms (200x faster than Windows' 5-second `IsHungAppWindow` threshold). Even when an application's UI thread is completely deadlocked inside a kernel wait or cross-process synchronous RPC, Cubit automatically switches into non-blocking kernel-only mode (`win32k` control tree, rectangles, and kernel captions with zero messages sent to the hung thread and automatic DWM capture fallback instead of `PrintWindow`), surfacing `UI MESSAGE PUMP BLOCKED` / `UNBLOCKED` transitions directly in cross-process `CAUSAL_DELTAS`.
  - **Multi-Process Causal Workspace Observer + ~3us OS Process Forensics & Visual Anomaly Oracle (`observe_workspace` & `step_workspace`):** Introspects all authorized windows across separate OS processes simultaneously into **one unified `@e1..@eN` reference namespace** (compressing unchanged windows to 1-line `[UNCHANGED]` markers in diff mode to cut LLM tokens and loop latency), fuses ~3-microsecond OS process forensics (`GetGuiResources` GDI/USER handle leak detection, `GetProcessTimes` CPU% distinguishing `SPIN_HANG` vs `0%-CPU WAIT_DEADLOCK`, `GetExitCodeProcess` NTSTATUS crash exit codes like `0xC0000005 STATUS_ACCESS_VIOLATION`, and automatic descendant PID discovery for `msedgewebview2.exe` / companion analyzers), and runs 1-frame DXGI visual-vs-geometry audits catching blank/dead unpainted surfaces and orphaned topmost overlays.
  - **Retroactive Pre-Failure Flight Recorder (`flight_recorder` / `cubit flight`):** Maintains a bounded dirty-rect-gated rolling frame ring buffer in the warm daemon (zero idle overhead when stopped) plus automatic step bookmarks, letting an agent dump a timestamped pre-failure replay contact sheet and event timeline *after* a non-deterministic crash, hang, or visual tear occurs.
  - **Tier 1 (Adaptive Single-RPC COM UIA + Sub-Microsecond Ref/Pattern Cache):** For pure composited apps (Chromium, Electron, VS Code, WPF, WinUI3, custom terminals), pulls bounded trees in a single `TreeScope_Subtree` COM RPC call, automatically switching to budgeted BFS on giant DOMs, backed by `IUIAutomation2` connection/transaction timeouts (200ms / 350ms) and hard caller watchdogs. Mirrors `@eN -> HWND` in RAM (<500 ns guardrail checks, zero COM round-trips) and caches `IUIAutomationValuePattern` / `IUIAutomationInvokePattern` handles per ref (~0.7 ms `SetValue`, ~2-3 ms `Invoke` in background without focus theft).
  - **Parallel Execution, Cursor Diagnostics & `EvalDigest`:** Runs capture and introspection concurrently across OS threads, surfaces `ClipCursor` confinement, active `SetCapture` locks, and modal `GUI_INMENUMODE` / `GUI_INMOVESIZE` states in `CursorState` and `Diagnostics`, and supports `ax_format: "digest"` to minimize LLM evaluation latency.
- **Differential Scroll-Aware Native WinRT OCR (`Windows.Media.Ocr`):** Caches the MTA WinRT `OcrEngine`, auto-inverts and contrast-stretches dark-mode surfaces (`bg_luma < 65`) in-place (~0.15 ms) for crisp colored/dim monospace text recognition, stitches column-fragmented lines back into clean reading order (~20 us), tracks 64-bucket perceptual row signatures that tolerate DirectWrite/ClearType fractional-DPI subpixel shifts (+-1 px) and bottom-padded viewports, supports DPI/resize-invariant normalized crops (`ocr_crop_norm`), reuses scrolled lines verbatim (0.45 ms on identical frames; 4-11 ms on scrolling streams vs 18-40 ms full-frame OCR), auto-trims empty background margins, and emits concise rolling-buffer `ocr_diff` deltas to minimize LLM context tokens. Supports `auto_ocr_fallback` when UIA is sparse or times out.
- **Strict User-Safety Authorization, Stuck-Input Auto-Release & Human Takeover Yielding:** Enforce allowlist-only input with `require_authorization: true` (`authorized_hwnds`, `authorized_pids`, `authorized_title_patterns`, `allowed_rect`) verified in ~2 microseconds before every pointer click, keystroke, or UIA/Win32 mutation, including full `GW_OWNER` / `GA_ROOTOWNER` owner-chain inheritance for legitimate owned modals, `#32768` context menus, and `ComboLBox` dropdowns while keeping unowned bystander windows and unauthorized processes strictly isolated. Automatically releases any held mouse buttons or modifier keys (`release_all_held_inputs`) if a script aborts or yields on `USER_TAKEOVER_DETECTED`.
- **Cross-Process & Dynamic OS-Mutation Handling (`run_script`):** Handle obscure multi-application state couplings and dynamic UI mutations locally in Rust without intermediate LLM turns:
  - Background cross-process `ElementSelector { pid, process_name, window_title_contains, wait_ready_ms }` introspects companion/daemon/host processes in <0.5 ms without stealing foreground focus or triggering unwanted blur events.
  - `StagedDrag` performs multi-phase drag-and-drop (`from` -> `hover_waypoint` -> dwell -> live `to` resolution while button remains held -> drop), enabling interaction with mid-drag dynamic UI such as 5-zone IDE docking compasses.
  - `WindowRelative` targets track moving/resizing windows via live `ClientToScreen` (~1 us).
  - `ScrollUntilVisible` scrolls clipped containers in closed-loop hardware wheel ticks (with automatic direction reversal and rim-margin centering) until offscreen controls enter the visible viewport.
  - `SetSlider` sets TrackBar/Slider controls to exact integer targets using proportional hardware mouse drag followed by closed-loop arrow-key micro-tuning.
  - `WaitCondition::WindowResponsive` probes `SendMessageTimeoutW(WM_NULL)` to detect the exact millisecond a janky/frozen UI thread unfreezes.
  - Declarative `interrupt_handlers` intercept mid-script window minimization (`WindowMinimized`) or surprise popups, recover, and retry interrupted transient-popup or multi-step `RepeatUntil` blocks transparently.
  - Closed-loop `RepeatUntil` + compositional `ScriptCondition` (`All`, `Any`, `Not`, `ElementState` with toggle, string, exact/range integer, selection, and focus checks) reconciles live GUI state across multiple processes simultaneously.
  - Single-syscall batched `KeyScript` streams, `EnsureFocus` focus validation/recovery, `If` branching, `Assert` checks, and `Checkpoint` snapshots.
- **Event-Driven Smart Settlement, Prompt-Sentinel Early Exit & Condition-Gated Local Watchers (`step` & `watch`):** Uses DXGI dirty-rect + `SetWinEventHook` reaction detection and visual quiescence waiting, supports `stop_on_ocr_contains` + `min_settle_ms` to exit settlement with 0 ms trailing silence wait the instant a ready sentinel appears in fresh OCR lines, and provides `watch` with local sub-15 ms `reflex_rules` so multi-round streams or async builds wait locally at <0.1 ms DXGI idle cost and wake the agent only on meaningful events. Uses high-resolution Windows waitable timers (`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`) and absolute virtual-desktop coordinates embedded directly on mouse button packets (reliable on bare metal, VMs, RDP, and Parsec).
- **Flexible Snipping & Multi-Frame Bursts:** Snip the full desktop, a monitor, foreground or named window (even occluded), an `@eN` element with padding, a custom rectangle, or dirty-only crops; capture single stills or multi-frame bursts with `frame_skip`, `interval_ms`, change-only filtering, and timestamped contact sheets.
- **Native MCP Server + Named Pipe Daemon:** Connect AI agents directly over MCP stdio (`cubit mcp`) or drive a persistent warm daemon over `\\.\pipe\cubit` (`cubit daemon`).

## Build

```powershell
cargo build --release
```

The binary is built at `target/release/cubit.exe`.

## MCP Configuration (Recommended)

> **Prefer the MCP server (`cubit mcp`) over CLI invocations whenever your agent supports MCP.** Running `cubit.exe` from a shell pays per-call process and shell startup overhead (often 3-4 seconds on Windows PowerShell) even when Cubit finishes in `<1 ms`. Keeping `cubit mcp` connected over stdio keeps the `CubitEngine`, DXGI surface, UIA handle cache, and guardrails hot in-process for ~1-5 ms tool round-trips.
>
> For a dedicated AI-agent playbook covering MCP-first patterns, guardrail locking, event-driven `watch` presets, and local reflex rules, see [AgentUsage.md](AgentUsage.md).

```json
{
  "mcpServers": {
    "cubit": {
      "command": "F:\\GitHub\\Cubit\\target\\release\\cubit.exe",
      "args": ["mcp"]
    }
  }
}
```

For strict per-window isolation, pass startup guardrail flags directly in `args` (and optionally `--also-serve-pipe` to share the same warm engine with CLI scripts):

```json
{
  "mcpServers": {
    "cubit": {
      "command": "F:\\GitHub\\Cubit\\target\\release\\cubit.exe",
      "args": [
        "mcp",
        "--titles", "MyTargetApp",
        "--lock-guardrails"
      ]
    }
  }
}
```

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `observe_workspace` | Multi-process causal workspace snapshot across separate OS processes with unified `@e1..@eN` refs, cross-process `CAUSAL_DELTAS`, ~3us OS process forensics, visual anomaly auditing, and optional SoM contact sheet |
| `step_workspace` | Execute 1..N actions (`hover`, `staged_drag`, `scroll_until_visible`, `set_slider`, `click`, `uia_invoke`, `uia_select`, `type_text`, etc.), wait for desktop settlement, and return cross-process causal deltas + forensics |
| `flight_recorder` | Retroactive pre-failure rolling ring buffer in the warm daemon (`start`, `stop`, `status`, `dump` timestamped replay contact sheet + event timeline) |
| `observe` | Parallel screen snip + hybrid `win32_fast`/UIA tree (`@eN` refs, `compact`/`diff`/`digest`/`json`) + SoM/grid overlay + WinRT OCR + WinEvents + anti-stall diagnostics |
| `step` | Execute 1..N actions, wait for event-driven visual settlement, run parallel `observe`, and report stall/change diagnostics in one call |
| `run_script` | Execute local interwoven mouse/keyboard/`KeyScript`/`EnsureFocus` pipelines with live semantic selectors, `If` branching, `RepeatUntil` loops, `Assert`, and `Checkpoint` |
| `capture_burst` | Multi-frame sequence capture with `frame_skip`, `interval_ms`, change-only filtering, and timestamped `contact_sheet` packing |
| `act` | Execute one or more input/UIA actions without screenshot capture |
| `wait_for` | High-frequency local Rust predicate wait (`visual_change`, `visual_settle`, `uia_element`, `window`, `ocr_text`, `pixel_color`) |
| `watch` | Condition-gated local watcher (up to 300s `max_wait_ms`) with optional `initial_actions`, event-driven `uia_value_source` (or zero-alloc DXGI + differential OCR), post-action wake filters (`post_wake_on_contains`, `post_wake_urgent_on_contains`, `post_wake_count`, `post_wake_ignore_echo`), `skip_actions_on_backlog_wake`, and sub-15 ms stateful `reflex_rules` |
| `list_windows` | Physical monitor topology (DPI, rects) + Z-ordered windows (DWM bounds, hung and UIPI status) |
| `inspect_element` | Deep UIA property, pattern, parent-chain, and child dump for an `@eN` ref or physical `(x, y)` point |
| `ocr` | Native Windows WinRT OCR returning exact screen bounding boxes per word and line |
| `pixel_probe` | Sub-millisecond 1x1 RGB pixel probe at `(x, y)` |
| `events` | Read or clear the live WinEvent ring buffer (focus, foreground, dialogs, popup menus, window lifecycle) |
| `set_guardrails` | Configure strict user-safety authorization (`require_authorization`, `authorized_hwnds`, `authorized_pids`, `authorized_title_patterns`, `allowed_rect`, `dry_run`, `restore_cursor`, `kill_switch_tripped`) |
| `benchmark` | Measure real p50/p95/min/max latencies on this machine (including optional closed-loop Win32 test target) |

## CLI Quick Reference

```powershell
# Start MCP stdio server (warm in-process engine)
cubit mcp

# Start persistent Named Pipe daemon (\\.\pipe\cubit)
cubit daemon

# Snip foreground window with Set-of-Marks overlay and compact AX tree
cubit observe --target foreground --overlay som --out fg.jpg

# Multi-frame burst capture into a timestamped contact sheet
cubit burst --target foreground --count 6 --skip 1 --interval-ms 40 --contact-sheet --out burst.jpg

# Run live benchmarks (add --closed-loop to test against built-in Win32 target)
cubit bench --iterations 15 --closed-loop

# Observe all authorized workspace processes (+ visual anomaly audit + Set-of-Marks contact sheet)
cubit workspace --visual-audit --contact-sheet --out workspace.jpg

# Execute an exploratory action and immediately inspect cross-process causal deltas + forensics
cubit step --workspace --diff --visual-audit '[{"action":"hover","target":"@e4","dwell_ms":160}]'

# Ultra-low-latency background terminal/canvas step with DPI-invariant crop, prompt-sentinel early exit, and differential OCR
cubit step --target hwnd:0x123456 --ocr --ocr-diff --ocr-crop-norm 0.011,0.150,0.964,0.729 --no-uia --no-image --min-settle-ms 45 --stop-ocr "Ready>" --set "@e18=status" --invoke "@e19"

# Condition-gated local watcher with event-driven UIA ValuePattern, reusable JSON preset, post-action wake filters, and stateful sub-15ms reflexes
cubit watch --target hwnd:0x123456 --uia-value "App.Output" --rules-file preset.json --set-line "App.Input=run" --post-wake "Ready>" --post-wake-any "ERROR:" --post-wake-count 3 --post-wake-ignore-echo --skip-actions-on-backlog-wake --max-wait-ms 60000

# Condition-gated local watcher with differential OCR streaming and emergency reflex
cubit watch --target hwnd:0x123456 --ocr-crop-norm 0.011,0.150,0.964,0.729 --set "@e18=run" --invoke "@e19" --wake "Finished" --wake "Error" --reflex-match "CRITICAL" --reflex-set "@e18=abort" --reflex-invoke "@e19" --max-wait-ms 20000

# Arm the daemon's retroactive pre-failure Flight Recorder and dump a replay contact sheet on anomaly
cubit flight start --max-frames 24 --interval-ms 120
cubit flight dump --last-n 12 --out replay.jpg

# Launch a blind, non-deterministic 7-process IDE + dual-Office-host + WebView2 anomaly troubleshooting session
cubit launch-mystery --level 5

# Run the 20-tier chaotic seeded Fuzz UI, OS-mutation, rich-interaction, and multi-process gauntlet
cubit fuzz --seed 2026 --tier 0 --mode auto --strategy hardware
cubit fuzz --seed 2026 --tier 0 --mode auto --strategy hybrid
```

### 20-Tier Fuzz, OS-Mutation & Multi-Process Gauntlet (`cubit fuzz`)

| Tier | Scenario & Adversarial Mutation Tested |
| --- | --- |
| `T1` | Shuffled controls, decoys, checkboxes, and single-syscall `KeyScript` PIN entry |
| `T2` | RGB pixel swatch probe, dynamic hotkey decode, and mid-flight layout shuffle |
| `T3` | Dense 82-control grid with disabled traps and asynchronous focus-stealing modal popup |
| `T4` | Pure owner-drawn GDI canvas (zero child `HWND`s / zero UIA) solved 100% via native WinRT OCR |
| `T5` | Combined swatch probe + cropped-ROI OCR + 80-control shuffle + focus-stealing modal |
| `T6` | Live sliding window (35 Hz motion) + floating toast overlay (`auto_unocclude` + `WindowRelative`) |
| `T7` | 130ms frozen UI thread (`WindowResponsive` `WM_NULL` wait) + destroyed/recreated `HWND`s + delayed enable |
| `T8` | Mid-script OS `SW_MINIMIZE` + surprise popup recovered reactively via declarative `interrupt_handlers` |
| `T9` | Unauthorized private vault window next to authorized target + human mouse-takeover (`USER_TAKEOVER_DETECTED`) |
| `T10` | Live responsive resize/reflow + flickering async PIN load + reactive form-reset bug caught via `RepeatUntil` |
| `T11` | Clipped scrollable viewport (`WS_CLIPCHILDREN` + scroll drift) + below-fold clip traps solved via `ScrollUntilVisible` |
| `T12` | Hover-dwell sensor unlock (`WM_MOUSEMOVE`) + `Drag` token across hazard into oscillating bay + precision `SetSlider` |
| `T13` | Multi-tab `SysTabControl32` page switching + `ComboBox` (`ComboLBox`) dropdown + `#32768` right-click context menu |
| `T14` | Splash self-destruction + 30ms zero-window gap + mid-workflow window crash/respawn across 3 distinct `HWND`s |
| `T15` | Combined single-process desktop gauntlet (tabs, scroll, dropdown, slider, drag-drop, `#32768` menu, async owned modal, bystander isolation) |
| `T16` | **2 OS Processes (`HostSheet` <-> `IdeWorkbench`):** Host cell-edit lock blocks IDE compile; IDE breakpoint freezes Host until Locals patch + `Continue (F5)` |
| `T17` | **2 OS Processes (`EditorHost` <-> `AnalyzerDaemon`):** Out-of-process AST analyzer lag/reconnect + deceptive always-enabled quick-fix stale-generation trap |
| `T18` | **2 OS Processes (`WorkbenchHost` <-> `LayoutController`):** Cross-process docking lock + dynamic 5-zone docking compass spawned mid-drag (`StagedDrag`) |
| `T19` | **2 OS Processes (`HostExcelSim` <-> `HostWordSim`):** Shared preference store with sibling dirty-on-blur (`WM_ACTIVATE`) clobber hazard + live preset/zoom sync |
| `T20` | **4 OS Processes (`OfficeHost` + `XlideWorkbench` + `VbaAnalyzer` + unauthorized `PrivateBrowser`):** Full cross-process IDE chaos gauntlet with strict multi-PID isolation |
