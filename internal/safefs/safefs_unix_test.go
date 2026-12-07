//go:build unix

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
