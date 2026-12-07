# `checkcert` — Test Suite & Live E2E Documentation

This document describes the architecture, execution flows, requirements, test inventory, coverage baseline, live Docker Compose E2E simulation, and maintenance procedures for the `checkcert` test suite.

---

## 1. Architecture, Design, and Principles of the Test Suite

The test suite enforces a strict boundary between fast, offline **unit/subprocess tests** (`go test -race ./...`), **fuzz/benchmark harnesses**, **high-concurrency stress tests** (`-tags=stress`), and **real containerized live E2E tests** (`-tags=integration`) orchestrated by [devops/diags/e2e](../devops/diags/e2e/README.md).

```mermaid
flowchart TD
    RUNNER["Test Orchestrator (test/run_tests.sh -> devops/diags/e2e)"]
    RUNNER --> UNIT["Unit & Subprocess Tests (default, -race)"]
    RUNNER --> MINIMAL["Minimal Build Smoke (-tags=minimal)"]
    RUNNER --> INT["Live Containerized E2E (-tags=integration)"]
    RUNNER --> STRESS["Concurrency Stress (-tags=stress)"]
    RUNNER --> EXTRA["Fuzz & Benchmarks (Fuzz*, Benchmark*)"]

    UNIT --> U1["package checkcert (cert, format, remote mocks)"]
    UNIT --> U2["internal/safefs (os.Root, bounds, Unix FIFO & SkipDir)"]
    UNIT --> U3["internal/report & internal/cli (sanitization, exit codes 0..130)"]
    UNIT --> U4["cmd/checkcert (compiled subprocess exit codes & SIGINT)"]

    INT --> DOCK["docker_stack.sh (WSL Docker / Native Docker)"]
    DOCK --> INIT["alpine:3.25 init -> genpki seeds e2e-data volume"]
    DOCK --> NGINX["nginx:alpine (ports 8443..8446 + 8080 healthz)"]
    NGINX --> E2E["test/live_e2e_test.go (compiled binary vs real TLS & PKI)"]
```

### Core Design Principles
1. **Defect-Focused Testing (Zero Test Tuning)**: Tests assert exact security, boundary, sanitization, and exit-code behavior to catch real bugs (for example, UTF-8 byte filtering and empty-path sanitization defects) rather than relaxing assertions around broken behavior.
2. **Zero Repo Pollution (`t.TempDir()` & Ephemeral State)**: All generated certificates, targets files, compiled test binaries, and coverage profiles live inside `t.TempDir()` or `mktemp -d` and are deleted automatically on exit.
3. **Cross-Platform Portability (Windows + WSL Linux)**: Pure stdlib tests execute identically on Windows (`windows/amd64`) and Linux (`linux/amd64` via WSL `AlmaLinuxOS-9`), with build-tagged `_unix_test.go` suites validating POSIX `mkfifo` (`O_NONBLOCK`), `chmod 0000` (`fs.SkipDir`), and `SIGINT` (`130`).
4. **Zero Mock Dependencies in Live E2E**: Integration tests run the compiled `checkcert` binary against a real `nginx:alpine` container serving 4 live TLS ports (`8443`–`8446`) backed by an OpenSSL-compatible Root/Intermediate/Leaf PKI generated inside a Docker Compose named volume (`e2e-data`).
5. **Tag-Isolated Execution**: `go test ./...` stays fast and Docker-free; live container tests require `-tags=integration` and `E2E_LIVE_STACK=1`, while stress runs use `-tags=stress`.

---

## 2. Logic Flow of the Tests (Positive & Negative Testing)

```mermaid
sequenceDiagram
    autonumber
    participant Runner as "test/run_tests.sh"
    participant Unit as "Unit & Subprocess Suites"
    participant Docker as "Docker Compose (alpine + nginx)"
    participant Bin as "Compiled checkcert Binary"

    Runner->>Unit: "1. go test -race -count=1 ./..."
    Unit->>Unit: "Positive: valid PEM/DER, key+cert, SANs, CA chain, formats, exit 0/2/3/4/5"
    Unit->>Unit: "Negative: oversized file, FIFO O_NONBLOCK, symlink escape, ANSI/CSV injection, exit 1/130"
    Unit-->>Runner: "All 6 packages PASS"

    Runner->>Docker: "2. docker_stack.sh --build (genpki -> nginx 8443..8446)"
    Docker-->>Runner: "Healthchecks green -> export stack.env (E2E_LIVE_STACK=1)"

    Runner->>Bin: "3. go test -race -tags=integration ./test/..."
    Bin->>Docker: "Positive: -target :8443 (-ca-file, exit 0), -target :8444 (-days 30, exit 2)"
    Bin->>Docker: "Negative: -target :8445 (expired, exit 3), -target :8446 (untrusted exit 4 vs -insecure exit 0)"
    Bin->>Docker: "Bulk: -targets file (NDJSON precedence exit 3 vs -strict exit 4, sorted CSV)"
    Bin-->>Runner: "TestLiveCheckCertE2E PASS"

    Runner->>Docker: "4. EXIT trap -> compose down -v --remove-orphans"
```

### Positive vs. Negative Coverage Matrix
- **Positive Paths**: Single/bundle PEM parsing, combined `PRIVATE KEY` + `CERTIFICATE` files, `.der`/`.cer`/`.crt` DER fallback, SAN fallback (`DNSNames`, `IPAddresses`, `URIs`, `EmailAddresses`), `-follow-symlinks` deduplication, `table`/`json`/`ndjson`/`csv` outputs, `-sort name|days|status`, valid remote Intermediate-signed TLS handshakes, and `-insecure` overrides.
- **Negative Paths**: Empty/corrupt/truncated PEM files, oversized files (`maxBytes+1`), non-regular files (directories, Unix FIFOs, devices), symlink escapes outside `os.Root`, unreadable subdirectories (`chmod 0000`), ANSI/C0/C1/BiDi/CSV formula injection payloads, invalid/mutually-exclusive CLI flags (`ExitUsageError`), `-days` overflow (`>36500`), expired/not-yet-valid certs (`ExitExpired`), untrusted remote chains (`ExitError`), empty directories (`ExitNoCerts`), and `SIGINT`/context cancellation (`ExitCancelled`).

---

## 3. Technical Requirements and Setup

### Dependencies
- **Go Toolchain**: Go `1.27.0+` (`go1.27.4` verified on Windows and WSL Linux).
- **Third-Party Go Modules**: None (`0` external Go dependencies).
- **Container Runtime (Live E2E only)**: Docker Engine / Docker Compose v2 (`docker compose`) natively on Linux/WSL2 (`29.10.0` verified) or via `wsl docker` on Windows Bash, plus [devops/diags/e2e](../devops/diags/e2e/README.md).
- **Optional Static Analysis Tools**: `govulncheck` and `golangci-lint` (verified in WSL).

### Environment Variables
| Variable | Set By | Purpose |
|---|---|---|
| `E2E_LIVE_STACK` | `e2e_finalize_stack` | Must equal `1` for `//go:build integration` tests to run (otherwise `t.Skip`) |
| `E2E_TLS_VALID_ADDR` | `e2e_finalize_stack` | Mapped `host:port` for valid Intermediate-signed TLS endpoint (`8443`) |
| `E2E_TLS_EXPIRING_ADDR` | `e2e_finalize_stack` | Mapped `host:port` for 10-day expiring TLS endpoint (`8444`) |
| `E2E_TLS_EXPIRED_ADDR` | `e2e_finalize_stack` | Mapped `host:port` for backdated expired TLS endpoint (`8445`) |
| `E2E_TLS_UNTRUSTED_ADDR` | `e2e_finalize_stack` | Mapped `host:port` for self-signed untrusted TLS endpoint (`8446`) |
| `E2E_PKI_DIR` | `e2e_finalize_stack` | Temporary host directory containing extracted `ca.crt` and real PKI fixtures |
| `E2E_PULL_POLICY` | User / `docker_stack.sh` | Image pull policy (`always` default; `missing` when `--no-pull` is passed) |
| `DEVOPS_HOME` | Optional | Explicit path to `devops` repo if not next to workspace |
| `GOOS` / `GOARCH` | User / hooks | Cross-compilation targets (`linux`/`amd64` for `genpki` container fixture) |

### Constraints
- Non-elevated Windows hosts cannot create OS symlinks without Developer Mode, so the two `symlinks` subtests in `internal/safefs/safefs_test.go` skip on Windows and execute in full on WSL Linux.
- Unix-only tests (`_unix_test.go`) require Linux/Unix (`wsl` on Windows) for `syscall.Mkfifo`, `chmod 0000`, and `SIGINT` signaling.
- `run_tests.sh` executes under Bash (`wsl` on Windows or native Linux Bash), never raw PowerShell for Docker orchestration.

---

## 4. Test Package Tree Structure

```text
checkcert/
├── cert_test.go                         # Core PEM/DER parsing, clock/NotBefore math, SANs, WriteReport
├── cert_fuzz_test.go                    # FuzzParsePEMCertificates fuzz target
├── format_test.go                       # SortReports, JSON, NDJSON streaming, CSV formula escaping
├── remote_test.go                       # CheckTargets, StreamTargets, LoadRootCAs, ReadTargetsFile
├── bench_test.go                        # testing.B.Loop benchmarks (PEM parse, eval, 100-file CheckDir)
├── cmd/checkcert/
│   ├── main_test.go                     # Compiled subprocess CLI integration tests (exit codes 0..5)
│   └── main_unix_test.go                # //go:build unix SIGINT subprocess test (exit 130)
├── internal/
│   ├── cli/cli_test.go                  # Flag parsing, mutual exclusion, precedence, Run end-to-end
│   ├── remote/remote_test.go            # ParseTarget (IPv4/IPv6), ParseTargetsList, VerifyLeafChain
│   ├── report/report_test.go            # SanitizeDisplay (ANSI/C0/C1/BiDi/UTF-8), SanitizeCSVField, table/CSV
│   └── safefs/
│       ├── safefs_test.go               # NormalizeExt, size bounds, os.Root confinement, symlinks, cancel
│       ├── safefs_unix_test.go          # //go:build unix FIFO O_NONBLOCK & chmod 0000 SkipDir tests
│       └── safefs_bench_test.go         # testing.B.Loop WalkDir benchmark
└── test/
    ├── compose.yaml                     # alpine:3.25 setup + nginx:alpine 4-port TLS stack
    ├── e2e_project.sh                   # Project config, genpki build/seed, stack.env export hooks
    ├── run_tests.sh                     # Thin shim forwarding to devops/diags/e2e/run_tests.sh
    ├── helpers.go                       # //go:build integration || stress CLI/env helpers
    ├── live_e2e_test.go                 # //go:build integration live Docker Compose E2E suite
    ├── stress_test.go                   # //go:build stress high-concurrency 200-file Dir stress suite
    └── fixtures/genpki/main.go          # Stdlib X.509 PKI & nginx.conf generator for e2e-data
```

---

## 5. List of Tests

| Logical Group | Test Name | Technical Purpose / Description | Success Criteria (PASS / FAIL) |
|---|---|---|---|
| **Core Cert & PEM** | `TestParseCertificates` | Parses single PEM, key+cert PEM, multi-cert bundle, `.crt` DER fallback, corrupt PEM, key-only PEM, empty file, and truncated trailing PEM block. | **PASS**: Valid bundles return all certs; key bytes skipped; truncated/corrupt PEMs fail explicitly. |
| **Core Cert & PEM** | `TestEvaluateCertificatesClockAndBoundaries` | Tests atomic UTC clock evaluation (`NotBefore`, `Expired` `-1` day, `23h` -> `0` expiring, `30d12h` -> `30` valid, SAN-only CN). | **PASS**: Exact `Status` and `math.Floor` `DaysToExpire` without truncation bugs. |
| **Core Cert & PEM** | `TestCheckFileAndCheckDir` | Validates case-insensitive directory scan (`APP.PEM`), single-file read, and `-days` overflow rejection (`>36500`). | **PASS**: Both return `StatusValid`; overflow `ExpiringDays` returns error. |
| **Core Cert & PEM** | `TestEdgePathsAndSANFallbacks` | Exercises `DefaultWorkers`, empty/nil certs, URI/Email SANs, `Subject.String()` fallback, `CheckFile`/`StreamDir` error paths. | **PASS**: All error/fallback branches return expected `StatusInvalid` or errors without path duplication. |
| **Formatting & Sort** | `TestWriteReportAndSummarize` | Verifies `Summarize`, `[i/n]` bundle rendering, nil writer error, and unsupported format rejection. | **PASS**: Accurate counts, `[1/2]`/`[2/2]` labels, and explicit errors. |
| **Formatting & Sort** | `TestSortReportsAndFormats` | Tests `SortStatus`, `SortDays`, `SortNone`, JSON `[]` empty output, CSV formula escaping, NDJSON streaming, and ANSI/SAN sanitization. | **PASS**: Deterministic sorting, sanitized outputs, and writer error propagation. |
| **Remote Core** | `TestCheckTargetsExpiredUntrustedAndValid` | Tests `LoadRootCAs`, `ReadTargetsFile`, valid/expired/bad/untrusted/insecure remote TLS targets via `httptest.NewUnstartedServer`. | **PASS**: Captures expired `NotAfter`, flags `StatusUntrusted` without CA, passes with `-insecure`/CA. |
| **Remote Core** | `TestStreamTargetsCancellation` | Verifies `StreamTargets` exits cleanly on a cancelled `context.Context`. | **PASS**: Returns `context.Canceled` without hanging. |
| **Fuzzing** | `FuzzParsePEMCertificates` | Fuzzes `ParseCertificates` + `EvaluateCertificates` across PEM, DER, combined key+cert, and arbitrary bytes. | **PASS**: Zero panics, crashes, or report-count mismatches. |
| **Benchmarks** | `BenchmarkParseCertificatesSingle` / `Bundle10` / `EvaluateCertificates` / `CheckDir100` | `testing.B.Loop` microbenchmarks for single PEM, 10-cert bundle, evaluation, and 100-file `CheckDir`. | **PASS**: Completes cleanly with reproducible `ns/op`. |
| **Remote Helpers** | `TestParseTarget` | Tests `host`, `host:port`, IPv4, IPv6 `[::1]`/`2001:db8::1`, URL rejection, and invalid ports (`0`, `70000`, `abc`). | **PASS**: Valid targets normalize to `host:port`; malformed targets return errors. |
| **Remote Helpers** | `TestParseTargetsList` | Parses line-delimited targets skipping `#` comments/blank lines and detects oversized tokens (`>64 KiB`). | **PASS**: Extracts valid targets cleanly; returns `bufio.Scanner` error on oversized line. |
| **Remote Helpers** | `TestFetchPeerCertificatesAndVerify` | Validates TLS handshake cert extraction, timeout `<=0` guard, unreachable port error, and `VerifyLeafChain` trust checks. | **PASS**: Succeeds with server root CA, fails with empty pool or invalid args. |
| **SafeFS & OS** | `TestNormalizeExt` / `TestHasMatchingExt` | Validates `.` normalization, whitespace trimming, traversal/wildcard rejection, and case-insensitive extension boundary matching. | **PASS**: `.pem`/`crt`/`CERT.PEM` match; `foocrt`/`../pem`/empty fail. |
| **SafeFS & OS** | `TestReadRegularFileBoundsAndSymlinks` | Verifies exact `maxBytes` pass, `maxBytes+1` rejection, directory rejection, and symlink skip vs. follow. | **PASS**: Oversized/non-regular files rejected; symlinks gated by `followSymlinks`. |
| **SafeFS & OS** | `TestWalkDirConfinementAndSymlinks` | Verifies `os.Root` confinement, intra-root symlink deduplication, and root-escape symlink rejection. | **PASS**: Valid file scanned once; escaped symlink emits error entry. |
| **SafeFS & OS** | `TestWalkDirCancellation` / `TestDefaultWorkersAndEdgeErrors` | Validates `WalkDir` cancellation, `DefaultWorkers` bounds (`4..32`), and empty/nil argument guards. | **PASS**: Empty `dir` and nil callbacks return errors immediately. |
| **SafeFS Unix** | `TestFIFONonBlockingGuard` | Creates a real POSIX FIFO (`syscall.Mkfifo`) and tests `ReadRegularFile` + `WalkDir` under a 2s timeout. | **PASS**: Fails immediately via `O_NONBLOCK` without hanging `open(2)`. |
| **SafeFS Unix** | `TestWalkDirUnreadableSubdirContinues` | Sets `chmod 0000` on a subdirectory alongside an accessible sibling directory. | **PASS**: Emits error entry for locked dir (`fs.SkipDir`) and scans accessible certs. |
| **SafeFS Bench** | `BenchmarkWalkDir100` | `testing.B.Loop` benchmark across 100 nested PEM files using bounded workers. | **PASS**: Completes cleanly with exact 100-entry count. |
| **Sanitization & Output** | `TestSanitizeDisplay` / `TestSanitizeCSVField` | Tests `\t`/`\r`/`\n`, ANSI CSI/OSC/2-byte ESC, C0/C1 controls, Unicode BiDi overrides, invalid UTF-8 bytes, and CSV formula prefixes. | **PASS**: Unsafe sequences stripped/escaped while literal `U+FFFD` is preserved. |
| **Sanitization & Output** | `TestWriteTable` / `TestSanitizeEdgeCasesAndWriteCSV` | Tests table and CSV formatting (`-` placeholders for `StatusInvalid`, formula escaping, failing `io.Writer`). | **PASS**: Aligned/valid output and proper write error propagation. |
| **CLI & Exit Codes** | `TestParseArgsValidationAndHelp` | Tests `-h` exit `0` and all invalid/mutually-exclusive CLI flag combinations (`ExitUsageError = 1`). | **PASS**: `-h` returns `0`; every invalid invocation returns `1`. |
| **CLI & Exit Codes** | `TestResolveExitCodePrecedence` | Verifies alerting precedence (`1 > 130 > 3 > 4 > 2 > 5 > 0`), `-strict`, and `-ignore-empty`. | **PASS**: Exact exit code returned for every status combination. |
| **CLI & Exit Codes** | `TestRunEndToEnd` | Tests `cli.Run` across `-version`, `-file`, `-dir`, empty JSON `[]`, streaming NDJSON, `-targets`, `-ca-file`, `-insecure`, `ExitCancelled`, and failing writers. | **PASS**: Expected stdout/stderr and exit codes across all modes. |
| **Subprocess CLI** | `TestCLISubprocessExitCodes` | Executes compiled `checkcert` binary across exit codes `0`, `1`, `2`, `3`, `4`, `5`, `-strict`, `-ignore-empty`, and remote `httptest`. | **PASS**: Subprocess exits match exact documented diagnostic codes. |
| **Subprocess CLI Unix** | `TestCLISubprocessSIGINTExit130` | Sends real `os.Interrupt` (`SIGINT`) to compiled `checkcert` subprocess while waiting on a stalled TCP socket. | **PASS**: Process shuts down cleanly with exit code `130`. |
| **Live E2E (Docker)** | `TestLiveCheckCertE2E` (`integration` tag) | Runs compiled `checkcert` binary against live `nginx:alpine` TLS ports (`8443`–`8446`) and real PKI files (`7` subtests: `cli_version_smoke`, `live_valid_tls_endpoint_with_intermediate_chain`, `live_expiring_tls_endpoint`, `live_expired_tls_endpoint`, `live_untrusted_tls_endpoint_strict_vs_insecure`, `live_bulk_targets_file_ndjson_csv_and_precedence`, `live_local_pki_files_der_combined_and_symlinks`). | **PASS**: Exit `0`/`2`/`3`/`4` and JSON/NDJSON/CSV outputs match live container TLS states and local PKI files. |
| **Stress** | `TestHighVolumeConcurrencyStress` (`stress` tag) | Spawns `8` concurrent goroutines × `4` iterations streaming `200` PEM certs via `StreamDir` + `NewNDJSONStreamWriter` under `-race`. | **PASS**: Zero errors, zero races, exact `200` reports per run. |

---

## 6. Code Coverage Report

Target requirement: **80%+ statement coverage** across all library and internal packages.

### Latest Verified Coverage (WSL `AlmaLinuxOS-9`, `go1.27.4 linux/amd64`)

| Package | Statement Coverage | Notes |
|---|---:|---|
| `github.com/edsilegxrepo/checkcert` | **93.2%** | Root public library (`cert.go`, `format.go`, `remote.go`, `types.go`) |
| `github.com/edsilegxrepo/checkcert/internal/cli` | **95.3%** | Flag parsing, validation, exit codes, `Run` / streaming NDJSON |
| `github.com/edsilegxrepo/checkcert/internal/report` | **92.0%** | Display/CSV sanitization and `WriteTable` / `WriteCSV` |
| `github.com/edsilegxrepo/checkcert/internal/remote` | **88.9%** | `ParseTarget`, `FetchPeerCertificates`, `VerifyLeafChain`, `ParseTargetsList` |
| `github.com/edsilegxrepo/checkcert/internal/safefs` | **87.6%** | `os.Root` `WalkDir`, `ReadRegularFile`, FIFO `O_NONBLOCK`, `SkipDir` |
| `github.com/edsilegxrepo/checkcert/cmd/checkcert` | 0.0% | 5-line `main()` wrapper; verified end-to-end via compiled subprocess tests |
| `github.com/edsilegxrepo/checkcert/test/fixtures/genpki` | 0.0% | E2E-only Docker volume fixture seeder binary |
| **Production Packages Subtotal (`. ./internal/...`)** | **91.8%** | Exceeds 80% requirement |
| **Full Module Total (`./...`)** | **82.4%** | Exceeds 80% requirement even including CLI `main()` and `genpki` |

### Refreshing Coverage Without Repo Pollution

**Bash / WSL:**
```bash
cov="/tmp/checkcert-cov-$$.out"
go test -count=1 -coverprofile="${cov}" ./... && go tool cover -func="${cov}"
go test -count=1 -coverprofile="${cov}" . ./internal/... && go tool cover -func="${cov}" | tail -n 1
rm -f "${cov}"
```

**PowerShell:**
```powershell
$cov = Join-Path $env:TEMP "checkcert-cov-$PID.out"
try {
    go test -count=1 -coverprofile="$cov" ./...
    go tool cover -func="$cov"
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $cov
}
```

---

## 7. Realistic Data Simulation (Live Docker Compose E2E)

Live E2E tests (`//go:build integration`) simulate a production certificate monitoring environment with **zero mocked endpoints**:

1. **Fixture Initialization (`alpine:3.25` + [test/fixtures/genpki/main.go](test/fixtures/genpki/main.go))**:
   - Compiled natively for the Docker host architecture and executed inside the ephemeral `init` container against Docker volume `e2e-data`.
   - Generates a real multi-tier PKI: Root CA (`ca.crt`), Intermediate CA, 365-day valid leaf (`valid.pem` with intermediate chain), 10-day expiring leaf (`expiring.pem` with intermediate chain), backdated expired leaf (`expired.pem`), untrusted self-signed leaf (`untrusted.pem`), combined `PRIVATE KEY` + `CERTIFICATE` PEM (`archive/combined.pem`), DER `.crt` (`valid.der.crt`), and symlinked `live/combined.pem`.
2. **Real TLS Endpoints (`nginx:alpine` in [test/compose.yaml](test/compose.yaml))**:
   - Exposes 4 real TLS listeners on dynamically allocated ephemeral host ports (`8443` valid, `8444` expiring, `8445` expired, `8446` untrusted) plus an HTTP healthcheck (`8080`).
3. **Full Workflow Coverage ([test/live_e2e_test.go](test/live_e2e_test.go))**:
   - Executes the freshly compiled `checkcert` binary across single `-target` checks, intermediate chain validation with `-ca-file`, `-insecure` overrides, bulk `-targets` files (`-workers 4`), `-format json|ndjson|csv|table`, `-sort days`, `-strict` vs. alerting precedence, DER/combined-PEM files, and `-follow-symlinks` deduplication.

---

## 8. How to Run the Tests

### Bash / WSL Linux (Recommended for Full Suite + Live Docker E2E)
```bash
# Full pipeline: unit (-race) -> minimal build -> live Docker Compose E2E -> stress (tears down containers/volumes)
./test/run_tests.sh all

# Individual stages
./test/run_tests.sh unit
./test/run_tests.sh minimal
./test/run_tests.sh int --no-pull          # Reuse cached alpine/nginx images
./test/run_tests.sh all --cleanup-all      # Also delete pulled images & prune Docker
./test/run_tests.sh stress
./test/run_tests.sh cleanup                # Force-reclaim any stale test containers/images

# Fuzzing & benchmarks
go test -fuzz=FuzzParsePEMCertificates -fuzztime=10s .
go test -run=NONE -bench=Benchmark -benchtime=100ms . ./internal/safefs

# Static security & lint checks
govulncheck ./...
golangci-lint run ./...
golangci-lint run --build-tags=integration ./test/...
golangci-lint run --build-tags=stress ./test/...
```

### PowerShell (Windows Host + WSL Delegation)
```powershell
# Windows unit and subprocess CLI integration tests (-race requires CGo/gcc; omit -race if disabled)
go vet ./...
go test -count=1 -race -v ./...

# Windows concurrency stress test
go test -tags=stress -count=1 -race ./test/...

# Windows benchmarks (avoid PowerShell quoting issues with -run=NONE -bench=Benchmark)
go test -run=NONE -bench=Benchmark -benchtime=50ms . ./internal/safefs

# Full Linux + Docker Compose E2E pipeline via WSL
wsl -- bash -lc "./test/run_tests.sh all"
```

---

## 9. Maintenance and Troubleshooting

| Symptom | Cause & Resolution |
|---|---|
| `TestReadRegularFileBoundsAndSymlinks/symlinks` or `TestWalkDirConfinementAndSymlinks/symlinks` skips on Windows | Non-elevated Windows lacks `SeCreateSymbolicLinkPrivilege`. Enable **Windows Developer Mode** or run via `wsl -- bash -lc "go test -race ./..."`. |
| `TestLiveCheckCertE2E` skips when running `go test -tags=integration ./test/...` directly | `E2E_LIVE_STACK` is unset because no Docker Compose stack is running. Run `./test/run_tests.sh int` so `docker_stack.sh` starts `nginx` and exports `stack.env`. |
| Benchmarks print `[no tests to run]` in PowerShell when passing `-run=^$` | PowerShell argument parsing can interfere with `^$` or `.`. Use `go test -run=NONE -bench=Benchmark ...`. |
| Stale Docker containers or volumes left after an aborted run (`SIGKILL`) | Run `./test/run_tests.sh cleanup` (or `wsl -- docker ps -a --filter label=checkcert.e2e=true`) to purge all labeled containers, networks, and `e2e-data` volumes. |
| `./test/run_tests.sh` reports `Unable to locate devops/diags/e2e/run_tests.sh` | Ensure `devops` exists at `../../private/devops/diags/e2e` or export `DEVOPS_HOME=/path/to/devops`. |
| `golangci-lint` reports unused helpers after modifying `test/helpers.go` | Keep `test/helpers.go` trimmed to helpers actively referenced by `//go:build integration \|\| stress` tests, and lint with `--build-tags=integration` and `--build-tags=stress`. |
