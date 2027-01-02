# Security policy

## Reporting a vulnerability

Report a vulnerability privately, not in a public issue or pull request:
[open a private report](https://github.com/WilliamSmithEdward/Cubit/security/advisories/new).
Only the maintainer sees it. Include the Cubit version, Windows version, and
target application context, and the smallest reproduction steps that show it,
with credentials and private data removed.

A confirmed vulnerability is fixed in a release on the GitHub releases page,
and the advisory is published with it, crediting you unless you ask otherwise.

## Supported versions

Only the latest release on the GitHub releases page receives security fixes.
Older releases are not maintained separately; update when a fix ships.

## Scope

Cubit is a local Windows desktop introspection and input automation engine
(CLI, named-pipe daemon, and MCP stdio server). It reads UI Automation trees,
Win32 window metadata, and screen pixels, and dispatches Windows input events
or UIA pattern calls to authorized target windows. It makes no outbound network
requests.

### Safe operation

- Always run long-lived daemons with `--hwnds <HWND> --lock-guardrails` (or
  `--pids` / `--titles` with `--lock-guardrails`) so input and observation are
  strictly confined to authorized windows.
- Guardrails locked at daemon startup cannot be relaxed via RPC or CLI.

## How the code is checked

Three workflows check every pull request and every push to `main`, and
their gates decide whether a change can merge: **CI passed**,
**Security passed** and **Malware scan passed**. A gate passes only when
every job before it did, and any unexpected finding fails it, whatever its
severity. Security also runs weekly, and Malware scan runs daily.

- **Code:** CodeQL for Rust and GitHub Actions, and Semgrep (`p/default`,
  `p/rust`, `p/security-audit`, `p/secrets`, `p/github-actions`), upload SARIF
  results to the repository's code scanning and to the Security report.
- **Workflows:** zizmor audits the GitHub Actions workflows; a finding fails
  Security.
- **Dependencies:** `rustsec/audit-check` audits `Cargo.lock` against the
  RustSec Advisory Database on every Security run.
- **Malware:** ClamAV, with signatures freshclam fetches and verifies on
  every run, and YARA-X, with the YARA Forge rules pinned to a release and
  its SHA-256, scan every tracked file and the built `cubit.exe` release binary.
- **OpenSSF Scorecard** rates the repository's security practices on every
  change to `main` and weekly, and the README badge shows the result.
  Checks that require multiple maintainers or organizations (such as
  code review by a second person) do not fit a single-maintainer project.

## Accepted findings

A finding is fixed, or accepted with a written reason in
`.github/security/accepted.toml` (static analysis) or
`.github/security/malware-accepted.toml` (malware scan). An entry matches on
the tool, rule, path, and for malware findings the file's SHA-256, so a changed
file needs another review. An entry that no longer matches fails the report
and must be removed. zizmor keeps its exceptions in `.github/zizmor.yml` or
inline beside the line they excuse, each with its reason. Current accepted
entries cover `std::env::current_exe()` in local self-spawning fuzz/test
harnesses (`src/fuzz_multiprocess.rs`, `src/mystery_lab.rs`), CodeQL's
`windows_core::w!()` proc-macro extraction warning under `build-mode: none`,
and Semgrep's generic `rust.lang.security.unsafe-usage.unsafe-usage` audit
note (excluded in `security.yml` because Win32/COM/DXGI FFI calls require
`unsafe` blocks).

## Pinning and updates

Everything the workflows run is pinned: actions to full commit SHAs,
runners to named OS releases, scanner images to digests, Python tools to
hash-locked lock files, Cargo dependencies via `Cargo.lock` (`--locked`),
the YARA Forge rules to a release and its SHA-256, and the YARA-X engine
to a release and its SHA-256. ClamAV's signatures change too often to pin, so
freshclam fetches and verifies them on every run.

Dependabot proposes updates to GitHub Actions, Cargo, and pip locks once a
version is a week old, and at once for a security advisory. The Update YARA
rules workflow proposes new YARA pins each week. A minor or patch update, and
the YARA pull request, merges itself once CI, Security and Malware scan pass;
a third-party major version waits for review.

## Releases

Pushing a `vX.Y.Z` tag runs `publish.yml`, which verifies that the tag matches
`Cargo.toml`, builds `cubit.exe` on `windows-2025`, packages
`cubit-X.Y.Z-windows-x86_64.zip` and `SHA256SUMS.txt`, runs the full Security
and Malware scan workflows, attests the release archives with
`actions/attest`, and publishes the GitHub release with the changelog section,
security and malware reports, and the Sigstore provenance bundle.

### Verifying a download

Verify a downloaded release archive against GitHub build provenance:

```powershell
gh attestation verify cubit-X.Y.Z-windows-x86_64.zip --owner WilliamSmithEdward
```

Or offline using the `.sigstore.json` bundle attached to the release:

```powershell
gh attestation verify cubit-X.Y.Z-windows-x86_64.zip --bundle cubit-X.Y.Z.sigstore.json --owner WilliamSmithEdward
```

## Repository settings

<!-- repo-standards:begin security-settings. Copied from WilliamSmithEdward/repo-standards, templates/security/settings-block.md. Change it there; the weekly rescan fails a copy that differs. -->
- `main` accepts changes only through a pull request that passes
  **CI passed**, **Security passed** and **Malware scan passed**. The
  ruleset has no bypass, for the owner either, and refuses force-pushes and
  deleting the branch.
- A `v*` release tag cannot be moved or deleted once pushed, except by a
  repository admin.
- A workflow that uses an action not pinned to a full commit SHA fails to
  run. Workflow tokens are read-only unless a job is granted more for
  itself.
- Secret scanning with push protection, Dependabot alerts and security
  updates, and private vulnerability reporting are on.
<!-- repo-standards:end -->
