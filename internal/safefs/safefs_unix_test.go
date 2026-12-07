//go:build unix

// safefs_unix_test.go tests Unix-specific FIFO non-blocking guards and chmod 0000 traversal behavior.
//
// OBJECTIVES:
// Verify O_NONBLOCK prevents FIFOs (named pipes) from blocking open(2) during ReadRegularFile and
// WalkDir, and ensure unreadable subdirectories emit per-entry errors without aborting sibling dirs.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestFIFONonBlockingGuard: Creates a POSIX FIFO via syscall.Mkfifo and bounds test duration.
//   - TestWalkDirUnreadableSubdirContinues: Drops 0000 permissions on one subdir and scans siblings.
//
// TEST STRATEGY:
// Uses POSIX-only primitives guarded by //go:build unix and restores directory permissions in
// t.Cleanup so TempDir removal succeeds cleanly.
package safefs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// --- 1. POSIX FIFO & Permission Guard Tests ---

// TestFIFONonBlockingGuard verifies FIFOs are rejected without blocking under a strict timeout.
func TestFIFONonBlockingGuard(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "pipe.pem")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		if _, err := ReadRegularFile(fifoPath, 1024, false); err == nil {
			errCh <- errors.New("ReadRegularFile on FIFO: expected error, got nil")
			return
		}

		var errCount atomic.Int64
		var unexpectedData atomic.Bool
		err := WalkDir(context.Background(), dir, ".pem", 1024, 2, false, func(e Entry) {
			if e.Err != nil {
				errCount.Add(1)
			} else {
				unexpectedData.Store(true)
			}
		})
		if err != nil {
			errCh <- fmt.Errorf("WalkDir returned error: %w", err)
			return
		}
		if unexpectedData.Load() {
			errCh <- errors.New("WalkDir on FIFO: expected error entry, got data")
			return
		}
		if errCount.Load() != 1 {
			errCh <- fmt.Errorf("expected 1 FIFO error entry, got %d", errCount.Load())
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO guard timed out (open(2) blocked)")
	}
}

// TestWalkDirUnreadableSubdirContinues verifies unreadable dirs report errors without halting walks.
func TestWalkDirUnreadableSubdirContinues(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not restrict root")
	}

	root := t.TempDir()
	okDir := filepath.Join(root, "ok")
	lockedDir := filepath.Join(root, "locked")
	if err := os.MkdirAll(okDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lockedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(okDir, "good.pem"), []byte("good"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockedDir, "secret.pem"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockedDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o755) })

	var okCount, errCount atomic.Int64
	err := WalkDir(context.Background(), root, ".pem", 1024, 2, false, func(e Entry) {
		if e.Err != nil {
			errCount.Add(1)
			return
		}
		okCount.Add(1)
	})
	if err != nil {
		t.Fatalf("WalkDir should continue past unreadable subdir, got err: %v", err)
	}
	if okCount.Load() != 1 {
		t.Fatalf("expected 1 accessible file, got %d", okCount.Load())
	}
	if errCount.Load() < 1 {
		t.Fatalf("expected at least 1 unreadable directory error entry, got %d", errCount.Load())
	}
}
