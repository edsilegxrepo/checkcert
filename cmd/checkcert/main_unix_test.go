//go:build unix

// main_unix_test.go verifies Unix signal handling (SIGINT -> exit 130) on the compiled binary.
//
// OBJECTIVES:
// Confirm main.go's signal.NotifyContext gracefully interrupts an in-flight TLS dial and exits
// with POSIX standard code 130 (128 + SIGINT).
//
// CORE COMPONENTS & DATA FLOW:
//   - TestCLISubprocessSIGINTExit130: Spawns checkcert against an unresponsive TCP listener, sends
//     os.Interrupt, and asserts exit code 130.
//
// TEST STRATEGY:
// Uses a localhost TCP listener that holds connections open without a ServerHello so the interrupt
// deterministically catches the subprocess mid-flight without timing flakiness.
package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// --- 1. Signal Cancellation Test ---

// TestCLISubprocessSIGINTExit130 verifies sending SIGINT to a running checkcert process yields 130.
func TestCLISubprocessSIGINTExit130(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan struct{})
	stopServer := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			close(accepted)
			// Hold connection open without sending ServerHello until test ends.
			select {
			case <-stopServer:
			case <-time.After(5 * time.Second):
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		close(stopServer)
		_ = ln.Close()
		<-done
	})

	cmd := exec.Command(testBinaryPath, "-target", ln.Addr().String(), "-timeout", "10s")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("timed out waiting for subprocess to connect")
	}

	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("failed sending SIGINT: %v", err)
	}

	waitErr := cmd.Wait()
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("expected ExitError(130), got %v", waitErr)
	}
	if exitErr.ExitCode() != 130 {
		t.Fatalf("SIGINT exit code = %d, want 130", exitErr.ExitCode())
	}
}
