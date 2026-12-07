# Code Review & Remediation Plan — `checkcert`

- **Repository**: `https://github.com/edsilegxrepo/checkcert` (`E:\data\devel\build\code\private\checkcert`)
- **Review Date**: 2026-11-15
- **Target Go Toolchain & Module**: `go 1.27.0+` / `github.com/edsilegxrepo/checkcert` (upgrading from `go 1.23.5` / `criticalsys.net/checkcert` in `go.mod`)
- **Current Footprint**: 282 lines of pure-stdlib Go across 5 root files (`main.go`, `config.go`, `file.go`, `certificate.go`, `report.go`), 0 third-party dependencies, 0 test files.
- **Note on Repo State**: `build.json` currently has uncommitted working-tree edits (`group`, `history` fields).
- **Status**: Locked Analysis & Blueprint (awaiting final go-ahead to implement).

---

## 1. Executive Summary

`checkcert` is a lightweight, zero-dependency Go CLI intended to monitor X.509 certificate expiration. While its zero-dependency footprint eliminates third-party supply-chain risk and `go vet ./...` currently passes cleanly, the codebase is **not yet production-ready**:

1. **Silent Monitoring Failures**: Invalid, unreadable, expired, and expiring certificates all exit with code `0`.
2. **Correctness Bugs**: Multi-certificate PEM bundles only check the first certificate; combined `key+cert` PEM files fail as `Invalid` if the private key appears first; `NotBefore` is never checked; `DaysToExpire` suffers from non-atomic clock reads and integer truncation.
3. **Security & DoS Risks**: `os.ReadFile` has no size cap or file-type check (vulnerable to OOM on huge files and `open(2)` blocking on FIFOs/device nodes); `filepath.Clean` does not prevent traversal or symlink escapes; untrusted X.509 `CommonName`/`Issuer` strings are written unsanitized into `text/tabwriter` (terminal/table injection).
4. **Scalability & Cross-Platform Bottlenecks**: Spawns an unbounded goroutine per file (FD/handle exhaustion on large trees) and uses `filepath.Walk` (`Lstat` per entry) instead of `fs.WalkDir`/`filepath.WalkDir`.
5. **Architecture & Verification Gaps**: Monolithic `package main` with hardcoded `os.Stdout`/`time.Now()`/`flag.CommandLine`, zero unit/race/fuzz tests, and metadata drift in `build.json`, `README.md`, and `SECURITY.md`.

---

## 2. Architectural Boundary: `checkcert` vs. `tlstester`

An inspection of the sibling repository `E:\data\devel\build\code\private\tlstester` (`v1.1.0`) establishes a clear, non-redundant division of labor:

> **Core Principle**: **`checkcert`** is built for **high-volume, shallow inspection and alerting** across large numbers of local certificate files and remote TLS endpoints. **`tlstester`** is built for **low-volume, deep protocol and cryptographic diagnostics** when investigating specific targets or alerts.

| Dimension | `checkcert` (Volume & Alerting) | `tlstester` (Deep Diagnostics) |
|---|---|---|
| **Primary Workload** | High-volume local trees, PEM bundles, and bulk remote endpoint lists | Targeted, deep troubleshooting and security auditing |
| **Per-Target Depth** | **Shallow & fast**: 1 file read or 1 TLS handshake to capture `PeerCertificates`, check `NotBefore`/`NotAfter`, `-days` threshold, SAN/CN identity, and basic chain trust | **Deep**: TLS 1.0–1.3 & cipher sweeps (`-scan`), SNI/no-SNI probing, AIA OCSP revocation, CT SCT parsing, QUIC, HTTP GET assertions, ALPN, proxies, retries |
| **Memory & Streaming** | Streaming worker pipeline, pooled buffers, optional unsorted `ndjson` streaming for minimal RAM | Rich diagnostic structs, full handshake/probe capture |
| **Exit Semantics** | Granular alerting exit codes (`OK`, `Expiring`, `Expired`, `Error`, `NoCerts`) | Protocol/probe pass/fail/partial diagnostics |
| **Dependencies** | **Zero third-party dependencies** (pure Go 1.27+ stdlib) | Self-contained diagnostics CLI & importable library |

**Boundary Decisions:**
- `checkcert` will **not** implement cipher sweeps, TLS protocol downgrade testing, OCSP/AIA network requests, CT SCT parsing, HTTP probes, QUIC, or SOCKS/HTTP proxy routing (all belong exclusively in `tlstester`).
- `build.json` in `checkcert` must be updated to remove `"cipher suites"` from its description so metadata matches actual scope.
- Where flags overlap conceptually with `tlstester`, keep ergonomics familiar (e.g., `-workers`, `-timeout`, `-sni`, `-insecure`, `-days`).

---

## 3. Detailed Code Review Findings

### 3.1 Security

1. **OOM & Blocking-Open DoS (`certificate.go:45`)**
   - `os.ReadFile(cleanPath)` loads arbitrary file sizes into RAM without type or size checks.
   - On Linux, opening a FIFO (named pipe) with `os.Open()` blocks inside `open(2)` before `f.Stat()` can ever run; special files (`/dev/zero`, sockets, Windows named pipes) can hang or crash the process via OOM.
2. **Ineffective Path Traversal Guard & Symlink Escape (`certificate.go:41-45`, `file.go:13-21`)**
   - `cleanPath := filepath.Clean(filePath)` only normalizes lexically (`../../etc/passwd` remains `../../etc/passwd`), making the `Gosec G304` comment misleading.
   - `filepath.Walk` uses `Lstat`, so symlinked *files* pass `!info.IsDir()` and are followed by `os.ReadFile`, allowing reads outside `-dir`.
   - Note on `os.Root` (Go 1.27+): `os.Root` confines access within the root directory, **but** per `go doc os.Root`, it *does* follow symlinks whose targets stay inside the root and *does not* prohibit bind mounts, `/proc`, or Unix device files—so regular-file (`Mode().IsRegular()`) and non-blocking open checks remain mandatory.
3. **Output, Terminal & CSV Injection (`report.go:40-48`)**
   - `report.FileName`, `report.CommonName`, `report.Issuer`, and `errMsg` are untrusted strings written verbatim into `text/tabwriter`.
   - Crafted ASN.1 fields or filenames containing `\t`, `\r`, `\n`, ASCII control bytes (`\x00`–`\x1f`, `\x7f`), C1 controls (`U+0080`–`U+009F`), Unicode BiDi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`), or ANSI escape sequences (`\x1b[...`) can forge rows or execute terminal escape injection.
   - Adding `-format csv` also introduces CSV formula injection risks (`=`, `+`, `-`, `@`, `\t`, `\r` cell prefixes) if not sanitized.
4. **Private Key Co-Location in Combined PEMs (`certificate.go:45-54`)**
   - Combined PEM files (nginx, HAProxy, stunnel) bundle private keys with certificates.
   - Non-certificate PEM blocks (`*PRIVATE KEY*`) must be skipped silently without ever copying key bytes or headers into errors, logs, or reports; pooled read buffers must be cleared via `clear(buf)` before returning to `sync.Pool` to prevent cross-file data leakage (noting that Go's GC cannot guarantee physical RAM wiping of heap allocations).
5. **Metadata Claim Drift (`build.json:9-10`)**
   - `build.json` advertises SAN entries, chains, cipher suites, and remote endpoints, none of which exist in the current implementation.

### 3.2 Correctness & Logic Bugs

6. **Discarded `rest` in `pem.Decode` Breaks Bundles & Combined PEMs (`certificate.go:51-54`)**
   - `block, _ := pem.Decode(data)` inspects only the first block.
   - A `PRIVATE KEY` block before `CERTIFICATE` causes a false `StatusInvalid` (`"not a valid PEM certificate"`).
   - Multi-certificate bundles (leaf + intermediates + CA bundles) ignore all certificates after the first, missing expired intermediates/roots.
7. **Non-Atomic Clock Reads & Integer Truncation (`certificate.go:63-71`)**
   - `time.Until(cert.NotAfter)` and `time.Now().After(cert.NotAfter)` sample the clock twice and can disagree at the exact boundary.
   - `int(time.Until(cert.NotAfter).Hours() / 24)` truncates toward zero: 23h left -> `0` days; 12h expired -> `0` days; 30d + 23h left with `-days 30` -> truncates to `30` and falsely flags `Expiring`.
8. **Missing `NotBefore` Validation (`certificate.go:62-72`)**
   - Certificates whose `NotBefore` is in the future (not yet valid) are reported as `StatusValid`.
9. **Missing Flag & Config Validation (`config.go:29-34`, `main.go:43-50`)**
   - Supplying both `-dir` and `-file` silently drops `-file`.
   - Negative `-days` (and unvalidated huge `-days` that would overflow `int64` `time.Duration`) is accepted.
   - Empty `-ext ""` matches every file in the tree; whitespace-only paths and path separators in `-ext` are accepted.
   - Unset compile-time `version` (`main.go:11`) prints `"PEM Certificate Expiration Checker - Version: "` with an empty suffix.
10. **Broken Extension Matching (`file.go:17`, `README.md:46`)**
    - `strings.HasSuffix(info.Name(), ext)` is case-sensitive and lacks dot boundaries (`-ext crt` from `README.md` matches `foocrt`; `.pem` misses `CERT.PEM`).
11. **Blank `CommonName` & Misleading `0` Days on `Invalid` (`certificate.go:76-77`, `report.go:40-48`)**
    - Modern SAN-only certificates leave `CommonName` empty, resulting in blank table cells.
    - `StatusInvalid` rows print `0` in `Days`, visually indistinguishable from "expires today".

### 3.3 Performance, Concurrency, Resource Utilization & Data Loss Prevention

12. **Unbounded Goroutine Fan-Out (`main.go:62-88`)**
    - Spawns one goroutine per file simultaneously with no worker pool limit, risking FD exhaustion (`RLIMIT_NOFILE` on Linux) or handle/RAM exhaustion on Windows.
13. **Expensive Directory Traversal (`file.go:13`)**
    - `filepath.Walk` performs an `Lstat` on every entry instead of using `DirEntry` (`fs.WalkDir` / `filepath.WalkDir`), adding significant syscall overhead on Windows NTFS and large Linux trees.
14. **Full Buffering & No Pipeline Streaming (`main.go:43-87`, `report.go:13-54`)**
    - `getFilesFromDir` materializes all paths in `[]string` before parsing starts; `tabwriter` buffers the entire output before `Flush()`; read buffers are allocated per file instead of reused via `sync.Pool`.
15. **Non-Deterministic Output Order (`main.go:82-85`)**
    - Collecting from `reportsChan` emits rows in random goroutine completion order.
16. **Walk Abort Causes Data Loss (`file.go:14-16`)**
    - Returning the first subdirectory `err` (e.g., `EACCES` on `/etc/ssl/private` or `System Volume Information`) aborts the entire scan and discards all valid results.
17. **No Context / OS Signal Cancellation (`main.go`)**
    - `SIGINT`/`SIGTERM` does not cleanly cancel directory walks, workers, or network operations.

### 3.4 Cross-Platform (Windows & Linux) Behavior

18. **Platform Semantics & Resource Tuning**:
    - Case-insensitive extension matching (`strings.EqualFold`) is required for Windows (`CERT.PEM`) and consistent on Linux.
    - Unix requires `O_NONBLOCK` during open (for `-file` or special files) so FIFOs never block `open(2)`, while Windows checks reparse points / reserved device names (`NUL`, `COM1`, handled by `os.Root`) + `Mode().IsRegular()`.
    - Default worker count should derive from `runtime.GOMAXPROCS(0)` (container/cgroup-quota aware in Go 1.25+, unlike `runtime.NumCPU()`), e.g. `min(max(runtime.GOMAXPROCS(0)*2, 4), 32)`.

### 3.5 Modularity, Maintainability, Hygiene & Consistency

19. **Flat Monolithic Layout & Zero Tests**:
    - All logic sits in `package main` coupled directly to `os.Stdout`, `os.Stderr`, `flag.CommandLine`, and `time.Now()`, with zero `*_test.go` files, race tests, fuzzers, or CI workflows.
20. **Inconsistent Error & Flag Handling**:
    - `flag.Parse()` uses `flag.ExitOnError` (exits `2`), whereas `validateConfig` exits `1`.
    - `os.ReadFile` errors duplicate the file path in the `Error` column alongside `report.FileName`.
21. **Dead Elements & Metadata Drift**:
    - `pem.Decode` discards `rest` (`certificate.go:51`).
    - Contact email mismatch: `support@criticalsys.net` (`build.json:11`) vs. `mis@criticalsys.net` (`SECURITY.md:13`).

---

## 4. Granular Diagnostic Exit Codes Design

Distinct diagnostic exit codes enable deterministic automation, alerting, and scripting:

| Exit Code | Constant | Meaning | Trigger Condition |
|---|---|---|---|
| `0` | `ExitOK` | **All Healthy** | All inspected certificates are valid, trusted (if remote/verified), and beyond `-days`. (Also `-h`/`--help` and `-version`.) |
| `1` | `ExitUsageError` | **CLI / Config Error** | Unknown/invalid flag, missing target, mutually exclusive modes, out-of-range `-days`/`-workers`/`-timeout`/`-ext`. |
| `2` | `ExitExpiring` | **Expiring Warning** | At least one certificate expires within `-days` (and no higher-severity condition occurred). |
| `3` | `ExitExpired` | **Expired / Not Yet Valid** | At least one certificate is past `NotAfter` or before `NotBefore`. |
| `4` | `ExitError` | **Error / Invalid / Untrusted** | One or more targets failed read/network/PEM/X.509 parse (`StatusInvalid`), failed chain/hostname verification (`StatusUntrusted`), or hit unreadable directories. |
| `5` | `ExitNoCerts` | **No Targets Found** | `-dir` matched zero certificate files (overridable to `0` via `-ignore-empty`). |
| `130` | `ExitCancelled` | **Interrupted** | Cancelled via `SIGINT` / `SIGTERM` (`128 + 2`). |

**Alerting-First Precedence (highest wins across multi-target scans):**
`ExitUsageError (1)` > `ExitCancelled (130)` > `ExitExpired (3)` > `ExitError (4)` > `ExitExpiring (2)` > `ExitNoCerts (5)` > `ExitOK (0)`

*Rationale*: For a high-volume alerting utility, an **expired** production certificate (`3`) is an active outage and must not be masked by an unrelated `EACCES` file/directory error (`4`) elsewhere in the scan. An optional `-strict` flag can elevate `ExitError (4)` above `ExitExpired (3)` if desired.

---

## 5. Phased Implementation Plan

### Phase 1 — Priority 0 (P0): Architecture Foundation, Security, Correctness & Exit Codes
**Goal:** Establish the dual-use library + `cmd/` layout, fix every security and certificate-evaluation bug, and implement granular alerting exit codes.

1. **Module & Package Scaffolding (`go.mod`, root `package checkcert`, `internal/*`, `cmd/checkcert`)**:
   - Update `go.mod` to `module github.com/edsilegxrepo/checkcert` and `go 1.27.0`.
   - Create the target package layout immediately (avoiding mid-project rewrites) and delete the 5 legacy `package main` root files (`main.go`, `config.go`, `file.go`, `certificate.go`, `report.go`):
     - Root `package checkcert`: minimal public API (`Status`, `Report`, `Options`, `Format`, `Summary`, `EvaluateCertificates`, `CheckFile`, `CheckDir`, `StreamDir`, `WriteReport`).
     - `internal/safefs`: OS-confined filesystem access and bounded readers.
     - `internal/report`: output sanitization and formatters.
     - `internal/cli`: `flag.FlagSet` parsing, validation, `runtime/debug.ReadBuildInfo()` version fallback, and exit-code resolution.
     - `cmd/checkcert/main.go`: thin CLI entrypoint.
2. **Hardened File & PEM/DER Processing (`package checkcert`, `internal/safefs`)**:
   - **Directory confinement (`-dir`)**: Open via `os.OpenRoot(dir)` (`defer root.Close()`) and walk using `fs.WalkDir(root.FS(), ".", ...)`; reconstruct OS-native display paths via `filepath.Join(dir, filepath.FromSlash(rel))`.
   - **Symlink policy**: Skip symlinks by default (`d.Type()&fs.ModeSymlink != 0`) to prevent duplicate scans in `/etc/letsencrypt`-style trees; add `-follow-symlinks` to follow intra-root symlinks (still confined by `os.Root`) with canonical/file-ID deduplication.
   - **Non-blocking & regular-file enforcement**:
     - `internal/safefs/open_unix.go`: open files using `O_RDONLY | syscall.O_NONBLOCK` (`root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)` for `-dir`; `Lstat` + `syscall.Open`/`os.OpenFile` with `O_NONBLOCK` for single `-file` mode) followed by `f.Stat().Mode().IsRegular()` so FIFOs, sockets, and devices never block `open(2)`.
     - `internal/safefs/open_windows.go`: verify `!ModeSymlink` (when `-follow-symlinks=false`) and `f.Stat().Mode().IsRegular()` to block reparse-point escapes and special handles.
   - **Bounded size & truncation detection**: Read via `io.LimitReader(f, maxBytes+1)` (default `10 MiB`, `-max-file-size` flag) using `sync.Pool` buffers; reject with explicit size-limit error when `int64(len(data)) > maxBytes`. Clear pooled buffers via `clear(buf)` before returning to `sync.Pool`.
   - **Multi-block PEM + safe DER fallback**:
     - Loop `pem.Decode` over `rest` until exhausted; silently skip `*PRIVATE KEY*` blocks without ever exposing key material; parse every `CERTIFICATE` block with bundle index metadata (`[i/n]`).
     - Attempt `x509.ParseCertificate` (DER fallback) *only* when zero `-----BEGIN` markers exist and the file extension is `.der`, `.cer`, or `.crt`.
     - Return `StatusInvalid` if zero certificates exist in a file.
3. **Atomic Clock & Accurate Validity Logic (`package checkcert`)**:
   - Capture `now := time.Now().UTC()` once per evaluation/run (injectable clock function for deterministic testing).
   - Check `now.Before(cert.NotBefore)` -> `StatusNotYetValid`.
   - Compare expiration using `now.AddDate(0, 0, days)` (with validated `0 <= days <= 36500` to prevent `time.Duration` overflow) and compute `DaysToExpire = int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24))`.
   - Identity fallback: `Subject.CommonName` -> first SAN (`DNSNames`, `IPAddresses`, `URIs`, `EmailAddresses`) -> `Subject.String()`.
4. **Sanitized Output, CLI Validation & Granular Exit Codes (`internal/report`, `internal/cli`, `cmd/checkcert`)**:
   - Sanitize all untrusted strings (`FileName`, `CommonName`, `Issuer`, SANs, `Error`) by stripping/escaping ASCII controls (`\x00`–`\x1f`, `\x7f`), C1 controls (`U+0080`–`U+009F`), Unicode BiDi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`), ANSI escapes, `\t`, `\r`, and `\n`.
   - Deduplicate file paths from wrapped I/O error strings in report rows; render `-` for `Days` and `Expiration` on `StatusInvalid` rows (and display valid dates alongside `StatusNotYetValid` / `StatusUntrusted`).
   - Parse flags with `flag.NewFlagSet("checkcert", flag.ContinueOnError)` in `internal/cli`: handle `errors.Is(err, flag.ErrHelp)` -> exit `0`; validate mutual exclusion (`-dir` vs `-file` vs `-target`/`-targets`), `0 <= -days <= 36500`, `-workers > 0`, `-timeout > 0`, non-empty trimmed paths, and normalized `-ext` (ensure leading `.`, reject path separators).
   - Resolve `version` fallback via `runtime/debug.ReadBuildInfo()` (`"dev"` if unset).
   - Implement distinct exit codes (`0, 1, 2, 3, 4, 5, 130`), alerting precedence, `-ignore-empty`, and `-strict`.

**Phase 1 Exit Gate:** `go build ./cmd/checkcert`, `go vet ./...`, and P0 unit tests (PEM/key+cert/bundle/DER, clock & `NotBefore` math, sanitization, CLI validation, and exit-code precedence) pass under `go test -race ./...`.

---

### Phase 2 — Priority 1 (P1): Volume Parallelism, Streaming & Lightweight Remote Inspection
**Goal:** Optimize high-volume local scanning, add lightweight remote peer-certificate inspection, and support streaming/structured outputs.

5. **Streaming Worker Pool & Signal Cancellation (`package checkcert`, `internal/safefs`)**:
   - Normalize extension matching via `filepath.Ext` + leading `.` + `strings.EqualFold` (fixes `CERT.PEM` on Windows/Linux and `-ext crt` boundaries).
   - Handle unreadable subdirectories (`err != nil` in `fs.WalkDir`) by emitting a per-path `StatusInvalid` error report and returning `fs.SkipDir` instead of aborting the scan.
   - Stream discovered file entries into a bounded worker pool sized from `runtime.GOMAXPROCS(0)` (`min(max(runtime.GOMAXPROCS(0)*2, 4), 32)`, configurable via `-workers`).
   - Wire `signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)` through walks, workers, and remote dials (`ExitCancelled (130)`).
6. **Lightweight Remote Peer Certificate Inspection (`package checkcert`, `internal/remote`)**:
   - Add `-target host:port` (repeatable; defaults to `:443` via `net.SplitHostPort`/`net.JoinHostPort`, IPv6-safe) and `-targets <file>` (read with `internal/safefs` regular-file + size-cap checks), exposed via `checkcert.CheckTargets(ctx, targets, opts)`.
   - Connect using `net.Dialer.DialContext` + `tls.Client` + `tlsConn.HandshakeContext(ctx)` (`defer tlsConn.Close()`, default `-timeout 10s`, `MinVersion: tls.VersionTLS12`, SNI from target hostname or `-sni`).
   - Configure `InsecureSkipVerify: true` inside `tls.Config` paired with explicit post-handshake `x509.VerifyOptions` verification against system roots + optional `-ca-file` (unless `-insecure` skips trust verification), ensuring **expired, self-signed, and mismatched peer certificates are still captured** and evaluated for `NotAfter`/CN/SANs.
   - Classify trust/hostname failures as `StatusUntrusted` (`ExitError (4)` when dates are valid; `ExitExpired (3)` when expired/not-yet-valid).
   - **Strict boundary with `tlstester`**: No cipher sweeps, TLS 1.0/1.1 probing, OCSP/AIA requests, CT SCT parsing, proxies, or HTTP assertions.
7. **Deterministic Sorting & Output Formats (`package checkcert`, `internal/report`)**:
   - Route all output through a single writer goroutine to an injected `io.Writer` via `checkcert.WriteReport`.
   - Support `-format table|json|ndjson|csv`:
     - `ndjson`: streams rows immediately as workers finish (bounded memory for huge scans), unless `-sort` is requested.
     - `table` / `json` / `csv`: collects and sorts deterministically (target/filename + bundle index, or `-sort days|status|name`), with CSV formula-injection prefix escaping (`=`, `+`, `-`, `@`, `\t`, `\r`).

**Phase 2 Exit Gate:** `go test -race ./...` passes with remote `httptest.NewTLSServer` tests, bounded-worker concurrency tests, and `ndjson`/`csv`/`json`/`table` formatter tests.

---

### Phase 3 — Priority 2 (P2): Comprehensive Verification, Fuzzing, Benchmarks & CI
**Goal:** Achieve production-grade verification across Linux and Windows.

8. **Expanded Integration, Fuzz & Benchmark Suite**:
   - Subprocess CLI integration tests exercising every exit code (`0, 1, 2, 3, 4, 5, 130`), `-h`/`--help` (`0`), `-version` (`0`), `-ignore-empty`, and `-strict`.
   - Cross-platform filesystem tests covering `os.Root` traversal/symlink confinement, `-follow-symlinks` deduplication, unreadable directory `SkipDir` continuation, size-cap `maxBytes+1` rejection, and Unix FIFO non-blocking opens (build-tagged `_unix_test.go`).
   - Fuzz target `FuzzParsePEMCertificates` for PEM/DER parsing robustness.
   - `testing.B.Loop` benchmarks for directory walking and multi-cert PEM parsing.
9. **Cross-Platform CI Pipeline (`.github/workflows/ci.yml`)**:
   - Run on `ubuntu-latest` and `windows-latest`: `go vet ./...`, `go test -race ./...`, cross-compilation smoke check (`GOOS=linux` and `GOOS=windows`), `govulncheck`, and `golangci-lint` (including `gosec` rules), with all GitHub Actions pinned by commit SHA.

**Phase 3 Exit Gate:** All unit, integration, race, and fuzz smoke tests pass cleanly on both Windows and Linux CI runners.

---

### Phase 4 — Priority 3 (P3): Documentation & Metadata Alignment
**Goal:** Reconcile packaging metadata, security contacts, and user documentation with the implemented codebase.

10. **Align Metadata & Docs (`build.json`, `SECURITY.md`, `README.md`, `.github/dependabot.yml`)**:
    - Update `build.json`: set `"entrypoint": "./cmd/checkcert"` and update `"description"` to reflect local certificate file/bundle & lightweight remote peer-certificate expiration/SAN/chain inspection (removing `"cipher suites"`).
    - Reconcile contact email (`support@criticalsys.net` vs. `mis@criticalsys.net`) between `build.json` and `SECURITY.md`.
    - Update `README.md` with current flags, local + remote volume examples, `checkcert` vs. `tlstester` scope boundary, symlink/multi-cert PEM behavior, Go library usage snippet, and the granular exit-code table.
    - Update `.github/dependabot.yml` to monitor `github-actions` alongside `gomod`.

---

## 6. Finding-to-Phase Traceability Matrix

| Finding ID | Summary | Remediated In |
|---|---|---|
| `#1` | OOM & FIFO blocking-open DoS | Phase 1 (Task 2) & Phase 3 (Task 8) |
| `#2` | Ineffective `filepath.Clean` & symlink escape | Phase 1 (Task 2) & Phase 3 (Task 8) |
| `#3` | Terminal / tabwriter / CSV injection | Phase 1 (Task 4) & Phase 2 (Task 7) |
| `#4` | Private key co-location & buffer clearing | Phase 1 (Task 2) |
| `#5` | `build.json` scope/description drift | Phase 4 (Task 10) |
| `#6` | Discarded `rest` in `pem.Decode` (bundles & key+cert) | Phase 1 (Task 2) |
| `#7` | Non-atomic clock & integer truncation in `DaysToExpire` | Phase 1 (Task 3) |
| `#8` | Missing `NotBefore` validation | Phase 1 (Task 3) |
| `#9` | Missing flag validation & empty `version` | Phase 1 (Task 4) |
| `#10` | Broken extension matching (`-ext crt`, case sensitivity) | Phase 2 (Task 5) |
| `#11` | Blank CN on SAN-only certs & `0` days on `Invalid` | Phase 1 (Tasks 3, 4) |
| `#12` | Unbounded goroutine fan-out | Phase 2 (Task 5) |
| `#13` | `filepath.Walk` `Lstat` overhead | Phase 1 (Task 2) & Phase 2 (Task 5) |
| `#14` | Full buffering & missing `sync.Pool` / streaming | Phase 1 (Task 2) & Phase 2 (Task 7) |
| `#15` | Non-deterministic output order | Phase 2 (Task 7) |
| `#16` | Walk abort data loss on single `EACCES` directory | Phase 2 (Task 5) |
| `#17` | Missing `context.Context` & `SIGINT`/`SIGTERM` cancellation | Phase 2 (Task 5) |
| `#18` | Windows & Linux OS-specific handling & `GOMAXPROCS` sizing | Phase 1 (Task 2) & Phase 2 (Task 5) |
| `#19` | Monolithic `package main` & zero tests/CI | Phase 1 (Task 1) & Phase 3 (Tasks 8, 9) |
| `#20` | Inconsistent `flag` exit codes & duplicate error paths | Phase 1 (Task 4) |
| `#21` | Discarded `rest` & contact email mismatch | Phase 1 (Task 2) & Phase 4 (Task 10) |

---

**Next Step:** Review this finalized plan. Implementation will start with **Phase 1 (P0)** upon approval.
