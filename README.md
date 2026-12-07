# `checkcert` — High-Volume X.509 Certificate Expiration & Validity Monitor

`checkcert` is a zero-dependency Go (`1.27+`) CLI tool and importable library (`github.com/edsilegxrepo/checkcert`) designed for **high-volume, shallow certificate lifecycle monitoring and alerting** across local filesystem trees, multi-certificate PEM/DER bundles, and bulk remote TLS endpoints.

## Scope & Boundary (`checkcert` vs. `tlstester`)

- **`checkcert`** is optimized for **volume, low memory, streaming, and alerting exit codes**: checking `NotBefore`/`NotAfter` validity windows, `-days` renewal thresholds, SAN/CN identities, multi-certificate PEM bundles, and basic remote peer chain trust.
- **`tlstester`** (`github.com/edsilegxrepo/tlstester`) handles **low-volume, deep TLS diagnostics**: TLS 1.0–1.3 and cipher suite sweeps, SNI/no-SNI auditing, AIA OCSP revocation, CT SCT parsing, QUIC, HTTP/ALPN assertions, and proxy routing.

---

## Installation & Build

```bash
go install github.com/edsilegxrepo/checkcert/cmd/checkcert@latest
```

Or build from source:

```bash
go build -ldflags "-X main.version=v0.2.5" -o checkcert ./cmd/checkcert
```
*(When `-ldflags` is omitted, `-version` falls back to Go build module metadata or `"dev"`.)*

---

## Command-Line Flags

| Flag | Default | Description |
|---|---|---|
| `-dir` | `""` | Directory containing certificate files to scan recursively |
| `-file` | `""` | Single certificate file to check |
| `-target` | `[]` | Remote TLS endpoint `host[:port]` to check (repeatable; defaults to `:443`, IPv6-safe) |
| `-targets` | `""` | File containing remote `host[:port]` targets (one per line; `#` comments ignored; respects `-max-file-size` and `-follow-symlinks`) |
| `-ext` | `.pem` | File extension filter for `-dir` scans (case-insensitive, leading `.` optional) |
| `-days` | `30` | Flag valid certificates expiring within this many days (`0..36500`) |
| `-max-file-size` | `10485760` | Maximum bytes read per file (`10 MiB` default; oversized files fail explicitly) |
| `-workers` | `GOMAXPROCS*2` (clamped `4..32`) | Bounded concurrent worker goroutines |
| `-timeout` | `10s` | Dial and TLS handshake timeout for remote targets |
| `-sni` | `""` | Override TLS SNI and hostname verification for remote targets |
| `-insecure` | `false` | Skip remote TLS chain and hostname verification while still reporting validity dates |
| `-ca-file` | `""` | Custom PEM/DER CA bundle replacing system roots for remote chain verification (respects `-follow-symlinks`) |
| `-format` | `table` | Output format: `table`, `json`, `ndjson`, or `csv` |
| `-sort` | `""` | Sort order: `name`, `days`, or `status` (defaults to `name` except streaming `ndjson`) |
| `-follow-symlinks` | `false` | Follow symbolic links (`-file`, `-targets`, `-ca-file`, and intra-root `-dir` with file-ID deduplication) |
| `-header` | `false` | Include column headers in `table` or `csv` output |
| `-ignore-empty` | `false` | Exit `0` instead of `5` when a scan finds zero matching targets |
| `-strict` | `false` | Escalate read/parse/trust errors (exit `4`) above expired certificates (exit `3`) |
| `-version` | `false` | Display application version and exit |

*(Target modes `-dir`, `-file`, and remote `-target`/`-targets` are mutually exclusive; `-target` and `-targets` may be combined.)*

---

## Usage Examples

### 1. Check a single PEM or DER file
```bash
checkcert -file /etc/ssl/certs/server.pem -header
```

### 2. Scan a directory tree recursively
```bash
checkcert -dir /etc/ssl/certs -ext .crt -days 60 -header
```

### 3. High-volume directory or target scan streaming NDJSON
Streams one JSON object per line as workers complete (constant O(1) memory for `-dir`, `-target`, or `-targets` when `-sort` is omitted):
```bash
checkcert -dir /etc/pki -workers 16 -format ndjson
```

### 4. Bulk remote TLS peer certificate monitoring
```bash
checkcert -target example.com -target "[::1]:8443" -days 30 -format table -header
checkcert -targets endpoints.txt -ca-file internal-ca.pem -sort days -format csv -header
```

### 5. Inspect expired or self-signed remote endpoints
```bash
checkcert -target expired.local:443 -insecure -format json
```

---

## Certificate Parsing, Symlink & Security Behavior

- **Multi-Certificate Bundles & Combined PEMs**: All `CERTIFICATE` blocks in a PEM file are evaluated and labeled with bundle indices (`[1/N]`). Non-certificate blocks (such as `PRIVATE KEY` in combined nginx/HAProxy PEM files) are skipped silently without exposing key bytes.
- **Safe DER Fallback**: Files with `.der`, `.cer`, or `.crt` extensions and no `-----BEGIN` PEM markers are parsed as DER; malformed PEM files fail with PEM errors rather than misleading ASN.1 errors. *(Because `-ext` defaults to `.pem`, pass `-ext .der`, `-ext .cer`, or `-ext .crt` when scanning DER directories via `-dir`.)*
- **SAN Identity Fallback**: When `Subject.CommonName` is empty (standard for modern TLS certificates), the first SAN (`DNSNames`, `IPAddresses`, `URIs`, `EmailAddresses`) or `Subject.String()` is displayed.
- **Directory Confinement & Non-Blocking Reads**: Directory scans run inside `os.OpenRoot` via `fs.WalkDir`, reject non-regular files (FIFOs, sockets, devices; `O_NONBLOCK` on Unix), and cap file reads at `-max-file-size`. Unreadable subdirectories emit a `StatusInvalid` error row (`fs.SkipDir`) and continue, while an inaccessible `-dir` root returns `ExitError` (`4`).
- **Symlink Policy**: Symlinks are skipped by default to avoid duplicate scans in trees such as `/etc/letsencrypt`. Passing `-follow-symlinks` follows symlinks for `-file`/`-targets`/`-ca-file` and **within** the `-dir` root with OS file-ID deduplication while blocking root escapes.
- **Output Sanitization**: Untrusted fields (`Target`, `CommonName`, `Issuer`, `SANs`, `Error`) are sanitized against ANSI escape sequences, ASCII/C1 control characters, Unicode BiDi overrides, and CSV formula prefixes (`=`, `+`, `-`, `@`). Numeric `Days` cells remain unquoted integers (with `-` placeholders for `StatusInvalid` rows).

---

## Granular Exit Codes

| Exit Code | Constant | Meaning | Trigger Condition |
|---|---|---|---|
| `0` | `ExitOK` | All Healthy | All certificates valid, trusted (when verified), and beyond `-days` (also `-h`, `-version`, or empty with `-ignore-empty`) |
| `1` | `ExitUsageError` | CLI / Config Error | Invalid flag, missing or conflicting target flags, out-of-range options |
| `2` | `ExitExpiring` | Expiring Warning | At least one valid certificate expires within `-days` |
| `3` | `ExitExpired` | Expired / Not Yet Valid | At least one certificate is past `NotAfter` or before `NotBefore` |
| `4` | `ExitError` | Read / Parse / Trust Error | File read/parse failure, dial/handshake error, `StatusUntrusted` (on date-valid chains), inaccessible `-dir` root, or output write failure |
| `5` | `ExitNoCerts` | No Targets Found | Scan matched zero files or targets |
| `130` | `ExitCancelled` | Interrupted | Terminated via `SIGINT` / `SIGTERM` |

**Default Alerting Precedence:** `1` > `130` > `3` > `4` > `2` > `5` > `0`  
*(Pass `-strict` to elevate `4` above `3`.)*

---

## Go Library Usage

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/edsilegxrepo/checkcert"
)

func main() {
	opts := checkcert.DefaultOptions()
	opts.ExpiringDays = 30

	reports, err := checkcert.CheckDir(context.Background(), "/etc/ssl/certs", opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan error:", err)
	}

	_ = checkcert.WriteReport(os.Stdout, reports, checkcert.FormatOptions{
		Format:     checkcert.FormatTable,
		ShowHeader: true,
		Sort:       checkcert.SortDays,
	})
}
```

Additional exported helpers in `github.com/edsilegxrepo/checkcert`: `CheckFile`, `StreamDir`, `CheckTargets`, `StreamTargets`, `ParseCertificates`, `EvaluateCertificates`, `NewNDJSONStreamWriter`, `LoadRootCAs`, `ReadTargetsFile`, `SortReports`, and `Summarize` (with injectable `Options.Now` for deterministic clock testing).
