//go:build integration

// live_e2e_test.go executes live Docker-backed E2E tests against real nginx TLS endpoints and PKI fixtures.
//
// OBJECTIVES:
// Validate the compiled checkcert binary against real multi-tier TLS endpoints (valid, expiring,
// expired, untrusted) and extracted container PKI fixtures without mocking network or crypto layers.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestLiveCheckCertE2E: Builds binary -> connects to E2E_TLS_VALID/EXPIRING/EXPIRED/UNTRUSTED_ADDR ->
//     verifies JSON/CSV/NDJSON/exit-code contracts and local directory/DER/symlink fixtures.
//
// TEST STRATEGY:
// Exercises authentic live TLS handshakes and exit-code precedence (valid 0, expiring 2, expired 3,
// untrusted/error 4, strict escalation, streaming NDJSON, combined PEM key redaction, symlink dedup).
package test

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edsilegxrepo/checkcert"
)

// --- 1. Live Docker-Backed E2E Scenario Suite ---

// TestLiveCheckCertE2E runs end-to-end checks against live Docker TLS containers and PKI files.
func TestLiveCheckCertE2E(t *testing.T) {
	RequireLiveStack(t)

	binPath := BuildBinary(t, "checkcert-e2e", "../cmd/checkcert")
	validAddr := RequireEnv(t, "E2E_TLS_VALID_ADDR")
	expiringAddr := RequireEnv(t, "E2E_TLS_EXPIRING_ADDR")
	expiredAddr := RequireEnv(t, "E2E_TLS_EXPIRED_ADDR")
	untrustedAddr := RequireEnv(t, "E2E_TLS_UNTRUSTED_ADDR")
	pkiDir := RequireEnv(t, "E2E_PKI_DIR")

	caFile := filepath.Join(pkiDir, "ca.crt")

	t.Run("cli_version_smoke", func(t *testing.T) {
		code, stdout, stderr := RunBinaryCLI(t, binPath, nil, "-version")
		if code != 0 || !strings.Contains(stdout, "e2e-test") {
			t.Fatalf("-version: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("live_valid_tls_endpoint_with_intermediate_chain", func(t *testing.T) {
		code, stdout, stderr := RunBinaryCLI(t, binPath, nil,
			"-target", validAddr,
			"-ca-file", caFile,
			"-sni", "localhost",
			"-format", "json",
		)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%q stderr=%q)", code, stdout, stderr)
		}
		var reports []checkcert.Report
		if err := json.Unmarshal([]byte(stdout), &reports); err != nil {
			t.Fatalf("JSON unmarshal failed: %v\nout=%s", err, stdout)
		}
		if len(reports) != 2 {
			t.Fatalf("expected 2 chain certs (leaf + intermediate), got %d: %+v", len(reports), reports)
		}
		if reports[0].Status != checkcert.StatusValid {
			t.Fatalf("expected leaf Valid, got %+v", reports[0])
		}
	})

	t.Run("live_expiring_tls_endpoint", func(t *testing.T) {
		code, stdout, stderr := RunBinaryCLI(t, binPath, nil,
			"-target", expiringAddr,
			"-ca-file", caFile,
			"-sni", "localhost",
			"-days", "30",
		)
		if code != 2 || !strings.Contains(stdout, "Expiring") {
			t.Fatalf("expected exit 2 (Expiring), got %d (stdout=%q stderr=%q)", code, stdout, stderr)
		}
	})

	t.Run("live_expired_tls_endpoint", func(t *testing.T) {
		code, stdout, stderr := RunBinaryCLI(t, binPath, nil,
			"-target", expiredAddr,
			"-ca-file", caFile,
			"-sni", "localhost",
			"-format", "json",
		)
		if code != 3 {
			t.Fatalf("expected exit 3 (Expired), got %d (stdout=%q stderr=%q)", code, stdout, stderr)
		}
		var reports []checkcert.Report
		if err := json.Unmarshal([]byte(stdout), &reports); err != nil || len(reports) == 0 {
			t.Fatalf("invalid JSON output: err=%v out=%s", err, stdout)
		}
		if reports[0].Status != checkcert.StatusExpired || reports[0].DaysToExpire >= 0 {
			t.Fatalf("expected Expired with negative DaysToExpire, got %+v", reports[0])
		}
	})

	t.Run("live_untrusted_tls_endpoint_strict_vs_insecure", func(t *testing.T) {
		code, stdout, stderr := RunBinaryCLI(t, binPath, nil,
			"-target", untrustedAddr,
			"-ca-file", caFile,
			"-sni", "localhost",
		)
		if code != 4 || !strings.Contains(stdout, "Untrusted") {
			t.Fatalf("expected exit 4 (Untrusted), got %d (stdout=%q stderr=%q)", code, stdout, stderr)
		}

		code, stdout, stderr = RunBinaryCLI(t, binPath, nil,
			"-target", untrustedAddr,
			"-sni", "localhost",
			"-insecure",
		)
		if code != 0 || !strings.Contains(stdout, "Valid") {
			t.Fatalf("expected exit 0 with -insecure, got %d (stdout=%q stderr=%q)", code, stdout, stderr)
		}
	})

	t.Run("live_bulk_targets_file_ndjson_csv_and_precedence", func(t *testing.T) {
		tmpDir := t.TempDir()
		targetsFile := filepath.Join(tmpDir, "targets.txt")
		content := strings.Join([]string{
			"# Live nginx TLS endpoints",
			validAddr,
			expiringAddr,
			expiredAddr,
			untrustedAddr,
		}, "\n") + "\n"
		if err := os.WriteFile(targetsFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		// Default alerting precedence: Expired (3) > Untrusted (4) > Expiring (2).
		code, stdout, stderr := RunBinaryCLI(t, binPath, nil,
			"-targets", targetsFile,
			"-ca-file", caFile,
			"-sni", "localhost",
			"-workers", "4",
			"-format", "ndjson",
		)
		if code != 3 {
			t.Fatalf("expected exit 3 (alerting precedence), got %d (stdout=%q stderr=%q)", code, stdout, stderr)
		}
		lines := strings.Split(strings.TrimSpace(stdout), "\n")
		if len(lines) != 6 {
			t.Fatalf("expected 6 NDJSON lines (2+2+1+1 certs across 4 endpoints), got %d:\n%s", len(lines), stdout)
		}

		// -strict escalates Untrusted (4) above Expired (3); CSV format + header + sort.
		code, stdout, stderr = RunBinaryCLI(t, binPath, nil,
			"-targets", targetsFile,
			"-ca-file", caFile,
			"-sni", "localhost",
			"-strict",
			"-format", "csv",
			"-header",
			"-sort", "days",
		)
		if code != 4 {
			t.Fatalf("expected exit 4 (-strict), got %d (stderr=%q)", code, stderr)
		}
		rows, err := csv.NewReader(strings.NewReader(stdout)).ReadAll()
		if err != nil || len(rows) != 7 {
			t.Fatalf("expected 7 CSV rows (1 header + 6 cert rows), err=%v len=%d", err, len(rows))
		}
	})

	t.Run("live_local_pki_files_der_combined_and_symlinks", func(t *testing.T) {
		workDir := t.TempDir()
		archiveDir := filepath.Join(workDir, "archive")
		liveDir := filepath.Join(workDir, "live")
		if err := os.MkdirAll(archiveDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(liveDir, 0o755); err != nil {
			t.Fatal(err)
		}

		copyFixture := func(srcRel, dstPath string) {
			data, err := os.ReadFile(filepath.Join(pkiDir, srcRel))
			if err != nil {
				t.Fatalf("read fixture %s: %v", srcRel, err)
			}
			if err := os.WriteFile(dstPath, data, 0o600); err != nil {
				t.Fatalf("write fixture %s: %v", dstPath, err)
			}
		}

		combinedDst := filepath.Join(archiveDir, "combined.pem")
		copyFixture(filepath.Join("archive", "combined.pem"), combinedDst)
		copyFixture("valid.pem", filepath.Join(workDir, "valid.pem"))
		copyFixture("expiring.pem", filepath.Join(workDir, "expiring.pem"))
		copyFixture("expired.pem", filepath.Join(workDir, "expired.pem"))
		derDst := filepath.Join(workDir, "valid.der.crt")
		copyFixture("valid.der.crt", derDst)

		// Combined PRIVATE KEY + CERTIFICATE PEM succeeds without leaking private key bytes.
		code, stdout, stderr := RunBinaryCLI(t, binPath, nil, "-file", combinedDst)
		if code != 0 || strings.Contains(stdout, "PRIVATE KEY") {
			t.Fatalf("combined PEM: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		// DER .crt file succeeds.
		code, stdout, stderr = RunBinaryCLI(t, binPath, nil, "-file", derDst)
		if code != 0 || !strings.Contains(stdout, "Valid") {
			t.Fatalf("DER .crt: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		// Directory scan across workDir returns exit 3 (expired.pem).
		code, _, stderr = RunBinaryCLI(t, binPath, nil, "-dir", workDir, "-days", "30", "-header")
		if code != 3 {
			t.Fatalf("local dir scan: code=%d, want 3 (stderr=%q)", code, stderr)
		}

		// Symlink deduplication check (runs natively on Linux and privileged Windows).
		if err := os.Symlink(filepath.Join("..", "archive", "combined.pem"), filepath.Join(liveDir, "combined.pem")); err == nil {
			code, stdout, _ := RunBinaryCLI(t, binPath, nil, "-dir", workDir, "-follow-symlinks", "-format", "json")
			if code != 3 {
				t.Fatalf("follow-symlinks dir: code=%d, want 3", code)
			}
			var reports []checkcert.Report
			if err := json.Unmarshal([]byte(stdout), &reports); err != nil {
				t.Fatal(err)
			}
			// combined.pem (2 certs) deduplicated + valid.pem (2) + expiring.pem (2) + expired.pem (1) = 7
			if len(reports) != 7 {
				t.Fatalf("expected deduplicated 7 cert reports, got %d", len(reports))
			}
		} else if runtime.GOOS != "windows" {
			t.Fatalf("symlink failed: %v", err)
		}
	})
}
