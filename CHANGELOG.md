# Changelog

All notable changes to `checkcert` are documented in this file.

Versions and dates are reconstructed from Git tags (`v0.2.1`), `version.txt` / `build.json` revision history, and Git commit history (`git log --date=short`). Format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [v0.2.5] - 2026-11-01

- **Metadata & Documentation Alignment**: Updated `build.json` (`"entrypoint": "./cmd/checkcert"`, accurate scope description without `"cipher suites"`) and rewrote `README.md` with the `checkcert` vs. `tlstester` scope boundary, all 19 CLI flags, local/remote/NDJSON examples, PEM/DER/symlink/sanitization details, Go library usage snippet, and the granular exit-code table.
- **91.8% Statement Coverage & Defect Fixes**: Expanded edge-case and error-path unit tests (`87.6%`–`95.3%` per package; `91.8%` across `. ./internal/...`), uncovering and fixing two defects—dropping invalid 1-byte UTF-8 sequences in `report.SanitizeDisplay` via `utf8.DecodeRuneInString` and rejecting empty/whitespace `dir` before `filepath.Clean` in `safefs.WalkDir`.
- **Containerized Live E2E & Stress Suites (`test/`)**: Integrated `devops/diags/e2e` (`test/compose.yaml`, `test/e2e_project.sh`, `test/run_tests.sh`, `test/helpers.go`, `test/fixtures/genpki`, `test/live_e2e_test.go`, `test/stress_test.go`) serving 4 real `nginx:alpine` (`alpine:3.25` init) TLS endpoints (valid intermediate chain, expiring, expired, untrusted) and real PKI files (`-tags=integration`, `-tags=stress`) with automatic container/volume teardown and [TESTING.md](TESTING.md).
- **Linter, `gosec` & Vulnerability Hygiene**: Resolved all `errcheck` items, `gosec` findings (`os.OpenRoot` confinement in `safefs.ReadRegularFile`, `0o750`/`0o600` modes in `genpki`), `govulncheck` (`No vulnerabilities found`), and `golangci-lint` (`0 issues` across default, `integration`, and `stress` tags) alongside Windows and WSL Linux `-race` suites.

---

## [v0.2.4] - 2026-11-01

- **CLI Subprocess Integration Suite**: Added compiled-binary integration tests (`cmd/checkcert/main_test.go`, `main_unix_test.go`) exercising all exit codes (`0`, `1`, `2`, `3`, `4`, `5`, `130` via real `SIGINT` on Unix and cancelled context cross-platform), `-h`/`-version`, `-ignore-empty`, `-strict`, and remote mock TLS checks.
- **Linux / Unix Hardening Verification**: Added `safefs_unix_test.go` (`syscall.Mkfifo` non-blocking FIFO guard and `chmod 0000` `fs.SkipDir` continuation) plus `WalkDir` cancellation tests, verified on both Windows and Linux (WSL `AlmaLinuxOS-9`, zero skips under `-race`).
- **Fuzzing & `testing.B.Loop` Benchmarks**: Added `FuzzParsePEMCertificates` (`cert_fuzz_test.go`) and `testing.B.Loop` benchmarks (`bench_test.go`, `safefs_bench_test.go`) covering single/bundle PEM parsing, certificate evaluation, and 100-file directory scans.

---

## [v0.2.3] - 2026-11-01

- **Bounded Worker Pool & Streaming Pipeline**: Replaced sequential walk reads with a bounded `runtime.GOMAXPROCS(0)`-sized worker pool (`DefaultWorkers`, `-workers` flag) in `safefs.WalkDir` and single-collector serialization in `StreamDir` / `StreamTargets`.
- **Lightweight Remote TLS Peer Inspection**: Added `-target` (repeatable, default `:443`, IPv4/IPv6-safe) and `-targets` file ingestion (`internal/remote`, `remote.go`) using bounded `DialContext` + `HandshakeContext` (`MinVersion: tls.VersionTLS12`), capturing expired/untrusted peer chains and verifying trust post-handshake (`-ca-file`, `-sni`, `-insecure`, `StatusUntrusted`).
- **Deterministic Sorting & Structured Formats**: Added `SortReports` (`-sort name|days|status`), `FormatJSON` (`[]` on empty), `FormatCSV` (with formula-injection escaping), and `FormatNDJSON` with O(1)-memory streaming (`NewNDJSONStreamWriter`, `Summary.Add`) when `-sort` is unset.
- **Unified Sanitization & Verification**: Extended ANSI/C0/C1/BiDi sanitization across JSON and NDJSON outputs alongside table/CSV, and added mock TLS server, formatter, and race-verified concurrency tests (`go test -race ./...`).

---

## [v0.2.2] - 2026-11-01

- **Dual-Use Public Library + Thin CLI**: Refactored the flat `package main` monolith into a reusable Go 1.27+ library (`github.com/edsilegxrepo/checkcert`) with a thin `cmd/checkcert` CLI binary and isolated `internal/safefs`, `internal/report`, and `internal/cli` packages.
- **Filesystem & Memory Hardening**: Confined directory scans with `os.OpenRoot` + `fs.WalkDir`, added non-blocking regular-file guards (`O_NONBLOCK` on Unix, symlink controls, `-follow-symlinks` deduplication), bounded `10 MiB` reads (`io.LimitReader(f, maxBytes+1)`), and buffer clearing (`clear`).
- **Accurate Multi-Cert & Validity Parsing**: Added full multi-block PEM bundle parsing (skipping private-key blocks safely), safe DER fallback, atomic UTC clock math, `NotBefore` checks (`StatusNotYetValid`), SAN identity fallbacks, and `[i/n]` bundle indexing.
- **Injection-Safe Output & Diagnostic Exit Codes**: Sanitized ANSI/control/BiDi characters from rendered output, added `-` placeholders for invalid dates/days, replaced global flag parsing, and introduced distinct exit codes (`0`, `1`, `2`, `3`, `4`, `5`, `130`).
- **Automated Verification**: Added unit and race tests across all core/internal packages (`go test -race ./...`).

#### Added
- **Dual-Use Public Library + `cmd/` CLI Layout**:
  - Exported core library API at module root (`package checkcert` in `types.go`, `cert.go`, `format.go`): `Status`, `Format`, `Report`, `Options`, `FormatOptions`, `Summary`, `DefaultOptions`, `Summarize`, `ParseCertificates`, `EvaluateCertificates`, `CheckFile`, `CheckDir`, `StreamDir`, and `WriteReport`.
  - Added `cmd/checkcert/main.go` entrypoint with `SIGINT`/`SIGTERM` context wiring (`signal.NotifyContext`).
  - Added private packages: `internal/safefs` (OS-confined filesystem access), `internal/report` (sanitization and table writer), and `internal/cli` (flag parsing, validation, and exit-code resolution).
- **Granular Diagnostic Exit Codes**: Implemented `ExitOK` (`0`), `ExitUsageError` (`1`), `ExitExpiring` (`2`), `ExitExpired` (`3`), `ExitError` (`4`), `ExitNoCerts` (`5`), and `ExitCancelled` (`130`), with alerting-first precedence plus `-strict` and `-ignore-empty` flags.
- **New Certificate Statuses & Bundle Indexing**: Added `StatusNotYetValid` (`NotBefore` in the future), `StatusUntrusted`, SAN fallback (`DNSNames`, `IPAddresses`, `URIs`, `EmailAddresses`) when `CommonName` is empty, and `[i/n]` bundle indexing for multi-certificate PEM files.
- **Automated Test Suite**: Added unit and race tests across `cert_test.go`, `internal/safefs/safefs_test.go`, `internal/report/report_test.go`, and `internal/cli/cli_test.go`.
- **Architecture & Review Documentation**: Added `docs/REVIEW.md` with full security/architecture findings, `checkcert` vs. `tlstester` boundary, and a 4-phase remediation plan.

#### Changed
- **Go Toolchain & Module Path**: Upgraded `go.mod` from `go 1.23.5` / `criticalsys.net/checkcert` to `go 1.27.0` / `github.com/edsilegxrepo/checkcert`.
- **Multi-Block PEM & Safe DER Fallback**: `ParseCertificates` now iterates through all PEM blocks via `rest`, silently skips non-certificate blocks (e.g., `PRIVATE KEY`), rejects truncated `CERTIFICATE` blocks, and limits DER fallback strictly to `.der`/`.cer`/`.crt` files without PEM headers.
- **Atomic UTC Clock & Expiration Math**: Captured `time.Now().UTC()` once per evaluation/scan, switched threshold comparisons to `now.AddDate(0, 0, days)` (`0 <= days <= 36500`), and replaced truncating `int()` division with `math.Floor`.
- **CLI Flag Handling**: Replaced global `flag.Parse()` with `flag.NewFlagSet("checkcert", flag.ContinueOnError)` (`-h`/`--help` exits `0`), added `-max-file-size` and `-follow-symlinks`, enforced `-dir`/`-file` mutual exclusion, and resolved `-version` via `runtime/debug.ReadBuildInfo()` (`"dev"` fallback).
- **Table Output Clarity**: Rendered `-` placeholders for `Expiration` and `Days` on `StatusInvalid` rows and deduplicated redundant file paths from error messages.

#### Security
- **Traversal & Symlink Confinement**: Confined directory scans to `os.OpenRoot` + `fs.WalkDir(root.FS(), ".", ...)`; skipped symlinks by default with `-follow-symlinks` opt-in and OS file-ID deduplication (`internal/safefs/open_unix.go`, `open_windows.go`).
- **Non-Blocking & Bounded Reads**: Enforced `Mode().IsRegular()` checks and Unix `O_NONBLOCK` opens to prevent FIFO/device hangs, read via `io.LimitReader(f, maxBytes+1)` (default `10 MiB`), and cleared pooled/file buffers via `clear()`.
- **Output & CSV Sanitization**: Added `SanitizeDisplay` (strips ANSI escapes, C0/C1 controls, Unicode BiDi overrides, and normalizes `\t`/`\r`/`\n`) and `SanitizeCSVField` (formula-prefix escaping).

#### Removed
- Removed legacy flat `package main` files (`main.go`, `config.go`, `file.go`, `certificate.go`, `report.go`).

### 2026-10-22 — Build Metadata Cleanup (`6965cb3`, `e55baf8`)

#### Changed
- Migrated build metadata from `version.txt` to `build.json` (`version` `0.2.1`, `group`, and `history`) and updated `.github/dependabot.yml` configuration (`6965cb3`).

#### Removed
- Removed inadvertently committed `checkcert` binary from repository history (`e55baf8`).

### 2026-08-03 — Tag `v0.2.1` (`8e58e5b`)
- Updated `go.mod` module path from `criticalsys/checkcert` to `criticalsys.net/checkcert` and bumped `version.txt` from `0.2.0` to `0.2.1`.

### 2026-07-07 to 2026-07-19 — Repository Ignore Rules (`f80995c`, `c1adf32`)
- Added `.gitignore` covering binaries, secrets/keys/certs, transient logs, and tooling artifacts (`f80995c`), and expanded ignore patterns (`c1adf32`).

### 2026-03-16 — Linting & Inline Documentation (`93854c5`)
- Added `filepath.Clean` path normalization in `certificate.go`.
- Added package/type/function doc comments and inline comments across `certificate.go`, `config.go`, `file.go`, `main.go`, and `report.go`, and refined CLI flag descriptions.

### 2025-09-18 — Report Error Handling (`932bf16`, `f368e2d`)
- Updated `displayReport` in `report.go` and its caller in `main.go` to check and propagate `fmt.Fprintln`, `fmt.Fprintf`, and `tabwriter.Flush` errors (PR #2).

---

## [v0.2.0] - 2025-08-28

### 2025-08-28 — Documentation, License & Version Bump (`f1ad688`, `658981c`, `0552ca2`, `32e84c0`)
- Added MIT `LICENSE`, expanded `SECURITY.md` vulnerability reporting policy, updated `README.md` usage examples and overview, and removed compiled `checkcert` binary (`f1ad688`, `658981c`, `0552ca2`).
- Bumped `version.txt` from `0.1.4` to `0.2.0` (`32e84c0`).

### 2025-08-26 to 2025-08-27 — Modular Refactor & Concurrency (`e20fe5a`, `0e837d3`)
- Split monolithic `main.go` into `main.go`, `config.go`, `file.go`, `certificate.go`, and `report.go` (PR #1).
- Added concurrent certificate checking using goroutines, `sync.WaitGroup`, and buffered channels.
- Switched tabular output formatting to `text/tabwriter`.
- Added initial `README.md` and `SECURITY.md`.

---

## [v0.1.4] - 2025-03-06

### 2025-03-06 — Maintenance Bump (`b770531`)
- Bumped `version.txt` from `0.1.3` to `0.1.4`.

---

## [v0.1.3] - 2025-02-03

### 2025-02-03 — Initial Release & Tooling Setup (`9fa4ef9`, `78f9f30`, `927f2b7`, `b831955`)
- Added initial PEM certificate expiration checker CLI in `main.go` with `go.mod` (`mckesson/checkcert`, Go `1.23.2`) and `version.txt` (`0.1.3`) (`9fa4ef9`).
- Added `.github/dependabot.yml` for weekly Go module updates (`78f9f30`).
- Removed deprecated `io/ioutil` usage in `main.go` (`927f2b7`).
- Renamed Go module to `criticalsys/checkcert` and updated Go version in `go.mod` to `1.23.5` (`b831955`).
