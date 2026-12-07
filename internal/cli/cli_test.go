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
}
