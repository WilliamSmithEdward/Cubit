# Changelog

All notable changes to Cubit are documented in this file.

## [1.0.0] - 2027-01-01

### Added
- Event-driven UIA `ValueChanged` wakeups (`UIA_ValueValuePropertyId`) for zero-pixel `watch --uia-value` and `step --read-value` settlement at 0% idle polling CPU.
- Exact rolling-buffer UIA diffing (`--read-value-diff`), shared `(hwnd, node_name)` baselines across `observe`, `step`, and `watch`, and unseen inter-turn backlog wake evaluation.
- `AutomationId` and `Name`-based `UiaSetValue` resolution (`--set-line`, `--rule`) with automatic one-shot re-snapshot retry on UIA tree re-indexing and empty-snapshot cache protection.
- Stateful / conditional `watch` reflexes (`--rule-suppress <rule>:<ms>:<pattern>` and `--rule-unsuppress <rule>:<pattern>`) supporting timed and latched suppressions across both UIA and OCR watch modes.
- Opt-in pure-Rust visual control / unlabeled icon detector (`--detect-icons` on `observe` and `step`) emitting clickable `@v1..@vN` refs wired into `ActionTarget::Ref`.
- Lazy DXGI Desktop Duplication initialization so zero-pixel UIA sessions never hold an active `IDXGIOutputDuplication` handle.
- Two-tier hybrid Win32 + COM UIA introspection (`win32_fast`, `uia_island`), multi-process causal workspace observation, OS process forensics, pre-failure Flight Recorder, differential dark-mode WinRT OCR, irreversible window guardrails, native MCP stdio server, and warm named-pipe daemon.
- Full `repo-standards` CI, Security (CodeQL, Semgrep, zizmor, RustSec), Malware scan (ClamAV, YARA-X), OpenSSF Scorecard, and attested GitHub Release pipeline.
