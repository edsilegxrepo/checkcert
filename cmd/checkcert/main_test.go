// main_test.go executes compiled-binary subprocess tests against the real checkcert executable.
//
// OBJECTIVES:
// Verify end-to-end process exit codes (0, 1, 2, 3, 4, 5), flag handling, strict precedence,
// and remote target exit mapping via real OS subprocess execution.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestMain: Compiles the current package binary into a temporary directory once per test run.
//   - runCLI / writeCertPEM: Invokes the built binary with isolated fixtures and captures stdio/exit code.
//   - TestCLISubprocessExitCodes: Exercises all exit code transitions and precedence rules.
//
// TEST STRATEGY:
// Compiles an authentic binary once via TestMain (cleaned on exit) to verify real OS exit codes
// and stdio streams rather than relying solely on in-process library calls.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edsilegxrepo/checkcert"
)

// --- 1. Subprocess Build & Execution Harness ---

var testBinaryPath string

// TestMain compiles the checkcert binary into an ephemeral temp directory before running tests.
func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "checkcert-bin-*")
	if err != nil {
		panic(err)
	}
	binName := "checkcert"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	testBinaryPath = filepath.Join(tmpDir, binName)

	buildCmd := exec.Command("go", "build", "-ldflags", "-X main.version=v0.2.3-test", "-o", testBinaryPath, ".")
	if out, buildErr := buildCmd.CombinedOutput(); buildErr != nil {
		_ = os.RemoveAll(tmpDir)
		panic("go build failed: " + buildErr.Error() + "\n" + string(out))
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

// runCLI executes testBinaryPath with args and returns its exit code, stdout, and stderr.
func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(testBinaryPath, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("failed executing %v: %v", args, err)
	return -1, "", ""
}

// writeCertPEM writes an ephemeral self-signed ECDSA certificate PEM to path for CLI tests.
func writeCertPEM(t *testing.T, path, cn string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// --- 2. Subprocess Exit-Code Verification ---

// TestCLISubprocessExitCodes verifies exit codes 0-5 across version/help, usage validation errors,
// expiring/expired/invalid certs, default vs -strict precedence, empty dirs, and remote targets.
func TestCLISubprocessExitCodes(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.pem")
	expiringPath := filepath.Join(dir, "expiring.pem")
	expiredPath := filepath.Join(dir, "expired.pem")
	notYetPath := filepath.Join(dir, "future.pem")
	invalidPath := filepath.Join(dir, "invalid.pem")

	writeCertPEM(t, validPath, "valid.example.com", now.Add(-24*time.Hour), now.Add(90*24*time.Hour))
	writeCertPEM(t, expiringPath, "expiring.example.com", now.Add(-24*time.Hour), now.Add(5*24*time.Hour))
	writeCertPEM(t, expiredPath, "expired.example.com", now.Add(-48*time.Hour), now.Add(-2*time.Hour))
	writeCertPEM(t, notYetPath, "future.example.com", now.Add(24*time.Hour), now.Add(90*24*time.Hour))
	if err := os.WriteFile(invalidPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Exit 0: -version and -h.
	if code, out, _ := runCLI(t, "-version"); code != 0 || !strings.Contains(out, "v0.2.3-test") {
		t.Fatalf("-version: code=%d out=%q", code, out)
	}
	if code, _, _ := runCLI(t, "-h"); code != 0 {
		t.Fatalf("-h: code=%d, want 0", code)
	}

	// Exit 0: valid file.
	if code, out, _ := runCLI(t, "-file", validPath); code != 0 || !strings.Contains(out, "Valid") {
		t.Fatalf("valid file: code=%d out=%q", code, out)
	}

	// Exit 1: usage/config errors.
	if code, _, _ := runCLI(t); code != 1 {
		t.Fatalf("no args: code=%d, want 1", code)
	}
	if code, _, _ := runCLI(t, "-dir", dir, "-file", validPath); code != 1 {
		t.Fatalf("mutually exclusive flags: code=%d, want 1", code)
	}

	// Exit 2: expiring cert.
	if code, out, _ := runCLI(t, "-file", expiringPath, "-days", "30"); code != 2 || !strings.Contains(out, "Expiring") {
		t.Fatalf("expiring file: code=%d out=%q", code, out)
	}

	// Exit 3: expired cert and not-yet-valid cert.
	if code, _, _ := runCLI(t, "-file", expiredPath); code != 3 {
		t.Fatalf("expired file: code=%d, want 3", code)
	}
	if code, out, _ := runCLI(t, "-file", notYetPath); code != 3 || !strings.Contains(out, "NotYetValid") {
		t.Fatalf("future file: code=%d out=%q", code, out)
	}

	// Exit 4: invalid PEM file.
	if code, _, _ := runCLI(t, "-file", invalidPath); code != 4 {
		t.Fatalf("invalid file: code=%d, want 4", code)
	}

	// Alerting precedence on directory containing Valid, Expiring, Expired, Invalid:
	// Default returns 3 (Expired > Error > Expiring); -strict returns 4 (Error > Expired).
	if code, out, _ := runCLI(t, "-dir", dir, "-format", "json"); code != 3 {
		t.Fatalf("mixed dir default: code=%d, want 3\nout=%s", code, out)
	} else {
		var reports []checkcert.Report
		if err := json.Unmarshal([]byte(out), &reports); err != nil || len(reports) != 5 {
			t.Fatalf("expected 5 JSON reports, err=%v len=%d", err, len(reports))
		}
	}
	if code, _, _ := runCLI(t, "-dir", dir, "-strict"); code != 4 {
		t.Fatalf("mixed dir -strict: code=%d, want 4", code)
	}

	// Exit 5 vs Exit 0 with -ignore-empty on empty dir.
	emptyDir := t.TempDir()
	if code, _, _ := runCLI(t, "-dir", emptyDir); code != 5 {
		t.Fatalf("empty dir: code=%d, want 5", code)
	}
	if code, _, _ := runCLI(t, "-dir", emptyDir, "-ignore-empty"); code != 0 {
		t.Fatalf("empty dir -ignore-empty: code=%d, want 0", code)
	}

	// Remote target via subprocess (-insecure -> 0, untrusted -> 4).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	if code, _, _ := runCLI(t, "-target", addr, "-insecure"); code != 0 {
		t.Fatalf("remote -insecure: code=%d, want 0", code)
	}
	if code, _, _ := runCLI(t, "-target", addr); code != 4 {
		t.Fatalf("remote untrusted: code=%d, want 4", code)
	}
}
