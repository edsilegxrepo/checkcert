//go:build integration || stress

// Package test provides shared E2E and stress harness helpers built under integration or stress tags.
//
// OBJECTIVES:
// Standardize environment gating, temporary binary compilation in t.TempDir(), bounded subprocess
// execution, and IPv4/IPv6 endpoint formatting across live integration and stress suites.
//
// CORE COMPONENTS & DATA FLOW:
//   - RequireLiveStack / RequireEnv: Guard E2E execution against unprovisioned environments.
//   - BuildBinary / RunBinaryCLI: Build and invoke checkcert subprocesses with context deadlines.
package test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- 1. Environment & Subprocess Execution Helpers ---

const defaultCLITimeout = 30 * time.Second

// mergeEnv returns os.Environ() extended with extraEnv overrides when non-empty.
func mergeEnv(extraEnv []string) []string {
	if len(extraEnv) == 0 {
		return nil
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+len(extraEnv))
	index := make(map[string]int, len(base)+len(extraEnv))

	normalizeKey := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}

	addPair := func(pair string) {
		k, _, ok := strings.Cut(pair, "=")
		if !ok {
			return
		}
		nk := normalizeKey(k)
		if pos, exists := index[nk]; exists {
			out[pos] = pair
			return
		}
		index[nk] = len(out)
		out = append(out, pair)
	}

	for _, pair := range base {
		addPair(pair)
	}
	for _, pair := range extraEnv {
		addPair(pair)
	}
	return out
}

// RequireLiveStack skips the test when E2E_LIVE_STACK != "1".
func RequireLiveStack(t *testing.T) {
	t.Helper()
	if os.Getenv("E2E_LIVE_STACK") != "1" {
		t.Skip("Skipping live container E2E test: run ./test/run_tests.sh int to start Docker Compose stack")
	}
}

// RequireEnv returns the value of an environment variable or fails the test if unset/empty.
func RequireEnv(t *testing.T, key string) string {
	t.Helper()
	val := os.Getenv(key)
	if val == "" {
		t.Fatalf("Required E2E environment variable %s is unset (ensure e2e_finalize_stack exports it)", key)
	}
	return val
}

// BuildBinary compiles pkg into t.TempDir() and returns the executable path.
func BuildBinary(t *testing.T, name, pkg string) string {
	t.Helper()
	binName := name
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	// #nosec G204 -- Controlled test binary build
	cmd := exec.Command("go", "build", "-ldflags", "-X main.version=e2e-test", "-o", binPath, pkg)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Failed to build binary %s (%s): %v\n%s", name, pkg, err, string(out))
	}
	return binPath
}

// RunBinaryCLI executes a compiled binary in one-shot CLI mode with a bounded timeout.
func RunBinaryCLI(t *testing.T, binPath string, extraEnv []string, args ...string) (exitCode int, stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), defaultCLITimeout)
	defer cancel()

	// #nosec G204 -- Controlled test subprocess execution
	cmd := exec.CommandContext(ctx, binPath, args...)
	if env := mergeEnv(extraEnv); env != nil {
		cmd.Env = env
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("Command timed out after %s: %s %v\nstdout:\n%s\nstderr:\n%s",
			defaultCLITimeout, binPath, args, outBuf.String(), errBuf.String())
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), outBuf.String(), errBuf.String()
		}
		t.Fatalf("Failed to run %s %v: %v (stderr=%s)", binPath, args, err, errBuf.String())
	}
	return 0, outBuf.String(), errBuf.String()
}

// TCPAddress joins host and port cleanly for IPv4 and IPv6 endpoints.
func TCPAddress(host, port string) string {
	return net.JoinHostPort(host, port)
}
