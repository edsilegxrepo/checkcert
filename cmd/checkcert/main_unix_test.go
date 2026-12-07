//go:build unix

package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestCLISubprocessSIGINTExit130(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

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
