package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edsilegxrepo/checkcert"
)

func writeTestCertFile(t *testing.T, path string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemData, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParseArgsValidationAndHelp(t *testing.T) {
	var stderr bytes.Buffer

	// -h exits 0.
	if _, code, handled := ParseArgs([]string{"-h"}, &stderr); !handled || code != ExitOK {
		t.Fatalf("-h: got code=%d handled=%v, want code=0 handled=true", code, handled)
	}

	cases := []struct {
		name string
		args []string
	}{
		{name: "no target", args: nil},
		{name: "unknown flag", args: []string{"-nope"}},
		{name: "positional arg", args: []string{"-file", "a.pem", "extra"}},
		{name: "dir and file mutually exclusive", args: []string{"-dir", ".", "-file", "a.pem"}},
		{name: "negative days", args: []string{"-file", "a.pem", "-days", "-1"}},
		{name: "overflow days", args: []string{"-file", "a.pem", "-days", "36501"}},
		{name: "zero max file size", args: []string{"-file", "a.pem", "-max-file-size", "0"}},
		{name: "empty ext", args: []string{"-dir", ".", "-ext", ""}},
		{name: "traversal ext", args: []string{"-dir", ".", "-ext", "../pem"}},
		{name: "zero workers", args: []string{"-file", "a.pem", "-workers", "0"}},
		{name: "zero timeout", args: []string{"-target", "example.com", "-timeout", "0s"}},
		{name: "invalid format", args: []string{"-file", "a.pem", "-format", "xml"}},
		{name: "invalid sort", args: []string{"-file", "a.pem", "-sort", "bogus"}},
		{name: "dir and target mutually exclusive", args: []string{"-dir", ".", "-target", "example.com"}},
		{name: "file and targets mutually exclusive", args: []string{"-file", "a.pem", "-targets", "list.txt"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stderr.Reset()
			_, code, handled := ParseArgs(tc.args, &stderr)
			if !handled || code != ExitUsageError {
				t.Fatalf("args %v: got code=%d handled=%v, want code=%d handled=true", tc.args, code, handled, ExitUsageError)
			}
		})
	}
}

func TestResolveExitCodePrecedence(t *testing.T) {
	valid := checkcert.Report{Status: checkcert.StatusValid}
	expiring := checkcert.Report{Status: checkcert.StatusExpiring}
	expired := checkcert.Report{Status: checkcert.StatusExpired}
	notYet := checkcert.Report{Status: checkcert.StatusNotYetValid}
	invalid := checkcert.Report{Status: checkcert.StatusInvalid}

	if got := ResolveExitCode([]checkcert.Report{valid}, false, false, false); got != ExitOK {
		t.Fatalf("got %d, want %d", got, ExitOK)
	}
	if got := ResolveExitCode([]checkcert.Report{valid, expiring}, false, false, false); got != ExitExpiring {
		t.Fatalf("got %d, want %d", got, ExitExpiring)
	}
	if got := ResolveExitCode([]checkcert.Report{expiring, invalid}, false, false, false); got != ExitError {
		t.Fatalf("got %d, want %d", got, ExitError)
	}
	if got := ResolveExitCode([]checkcert.Report{expired, invalid}, false, false, false); got != ExitExpired {
		t.Fatalf("alerting precedence: got %d, want %d", got, ExitExpired)
	}
	if got := ResolveExitCode([]checkcert.Report{expired, invalid}, false, true, false); got != ExitError {
		t.Fatalf("strict mode: got %d, want %d", got, ExitError)
	}
	if got := ResolveExitCode([]checkcert.Report{notYet}, false, false, false); got != ExitExpired {
		t.Fatalf("notYetValid: got %d, want %d", got, ExitExpired)
	}
	if got := ResolveExitCode(nil, false, false, false); got != ExitNoCerts {
		t.Fatalf("empty dir: got %d, want %d", got, ExitNoCerts)
	}
	if got := ResolveExitCode(nil, false, false, true); got != ExitOK {
		t.Fatalf("empty dir ignore-empty: got %d, want %d", got, ExitOK)
	}
}

func TestRunEndToEnd(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	validFile := filepath.Join(dir, "valid.pem")
	expiredFile := filepath.Join(dir, "expired.pem")
	writeTestCertFile(t, validFile, now.Add(-24*time.Hour), now.Add(90*24*time.Hour))
	writeTestCertFile(t, expiredFile, now.Add(-48*time.Hour), now.Add(-24*time.Hour))

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"-version"}, &stdout, &stderr, "0.3.0")
	if code != ExitOK || !strings.Contains(stdout.String(), "0.3.0") {
		t.Fatalf("-version: code=%d stdout=%q", code, stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-file", validFile, "-header"}, &stdout, &stderr, "")
	if code != ExitOK || !strings.Contains(stdout.String(), "Valid") {
		t.Fatalf("valid file: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-dir", dir}, &stdout, &stderr, "")
	if code != ExitExpired {
		t.Fatalf("dir with expired cert: code=%d, want %d", code, ExitExpired)
	}

	emptyDir := t.TempDir()
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-dir", emptyDir}, &stdout, &stderr, "")
	if code != ExitNoCerts {
		t.Fatalf("empty dir: code=%d, want %d", code, ExitNoCerts)
	}

	// JSON format on empty directory still produces valid JSON array [].
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-dir", emptyDir, "-format", "json"}, &stdout, &stderr, "")
	if code != ExitNoCerts || strings.TrimSpace(stdout.String()) != "[]" {
		t.Fatalf("empty dir json: code=%d stdout=%q", code, stdout.String())
	}

	// Streaming NDJSON mode on dir.
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-dir", dir, "-format", "ndjson", "-workers", "2"}, &stdout, &stderr, "")
	if code != ExitExpired {
		t.Fatalf("ndjson dir: code=%d, want %d", code, ExitExpired)
	}
	if lines := strings.Split(strings.TrimSpace(stdout.String()), "\n"); len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d: %q", len(lines), stdout.String())
	}

	// Remote TLS target via httptest.NewTLSServer (-ca-file vs -insecure vs untrusted).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	caFile := filepath.Join(t.TempDir(), "srv-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-target", addr, "-ca-file", caFile, "-format", "csv", "-header"}, &stdout, &stderr, "")
	if code != ExitOK || !strings.Contains(stdout.String(), "Valid") {
		t.Fatalf("remote valid with ca-file: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-target", addr, "-insecure"}, &stdout, &stderr, "")
	if code != ExitOK {
		t.Fatalf("remote insecure: code=%d stderr=%q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"-target", addr}, &stdout, &stderr, "")
	if code != ExitError || !strings.Contains(stdout.String(), "Untrusted") {
		t.Fatalf("remote untrusted without ca: code=%d stdout=%q", code, stdout.String())
	}

	// Cancelled context maps to ExitCancelled (130) across all platforms.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	stdout.Reset()
	stderr.Reset()
	code = Run(cancelledCtx, []string{"-dir", dir}, &stdout, &stderr, "")
	if code != ExitCancelled {
		t.Fatalf("cancelled ctx: code=%d, want %d", code, ExitCancelled)
	}
}
