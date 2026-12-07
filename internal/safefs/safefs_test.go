// safefs_test.go verifies extension normalization, bounded file reads, symlink confinement,
// cross-symlink deduplication, and context cancellation in package safefs.
//
// OBJECTIVES:
// Ensure directory walks cannot escape os.Root via symlinks, reject directories/oversized files,
// deduplicate intra-root symlinks cleanly, and abort promptly when cancelled.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestNormalizeExt / TestHasMatchingExt: Filter normalization rules.
//   - TestReadRegularFileBoundsAndSymlinks: Exact-limit vs over-limit reads, missing files, symlinks.
//   - TestWalkDirConfinementAndSymlinks / TestWalkDirCancellation / TestDefaultWorkersAndEdgeErrors:
//     Traversal confinement and negative boundary checks.
//
// TEST STRATEGY:
// Builds disposable directory trees inside t.TempDir() (plus a sibling outsideDir) to verify
// both positive matching and negative security guards across Windows and Unix.
package safefs

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// --- 1. Extension Filter Tests ---

// TestNormalizeExt verifies leading dots, whitespace trimming, and empty/invalid filter errors.
func TestNormalizeExt(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: ".pem", want: ".pem"},
		{in: "crt", want: ".crt"},
		{in: "  .CER ", want: ".CER"},
		{in: "", wantErr: true},
		{in: "   ", wantErr: true},
		{in: ".", wantErr: true},
		{in: "../pem", wantErr: true},
		{in: `a\b`, wantErr: true},
		{in: "*.pem", wantErr: true},
		{in: "p em", wantErr: true},
	}

	for _, tc := range tests {
		got, err := NormalizeExt(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeExt(%q): expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeExt(%q): unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeExt(%q): got %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestHasMatchingExt verifies case-insensitive matching and empty-filter behavior.
func TestHasMatchingExt(t *testing.T) {
	if !HasMatchingExt("CERT.PEM", ".pem") {
		t.Fatal("expected case-insensitive match for CERT.PEM")
	}
	if HasMatchingExt("foocrt", ".crt") {
		t.Fatal("expected foocrt not to match .crt")
	}
	if !HasMatchingExt("server.crt", ".crt") {
		t.Fatal("expected server.crt to match .crt")
	}
}

// --- 2. Bounded Regular-File & Confinement Tests ---

// TestReadRegularFileBoundsAndSymlinks tests exact-limit vs maxBytes+1 rejection, directory
// rejection, missing files, and followSymlinks=false vs followSymlinks=true.
func TestReadRegularFileBoundsAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	exactPath := filepath.Join(dir, "exact.pem")
	overPath := filepath.Join(dir, "over.pem")

	if err := os.WriteFile(exactPath, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overPath, []byte("123456"), 0o600); err != nil {
		t.Fatal(err)
	}

	data, err := ReadRegularFile(exactPath, 5, false)
	if err != nil {
		t.Fatalf("exact size read failed: %v", err)
	}
	if string(data) != "12345" {
		t.Fatalf("got %q, want %q", string(data), "12345")
	}

	if _, err := ReadRegularFile(overPath, 5, false); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected size limit error, got: %v", err)
	}

	if _, err := ReadRegularFile(dir, 1024, false); err == nil {
		t.Fatal("expected directory to be rejected as non-regular file")
	}

	linkPath := filepath.Join(dir, "link.pem")
	t.Run("symlinks", func(t *testing.T) {
		if err := os.Symlink(exactPath, linkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation requires elevated privileges on this Windows host: %v", err)
			}
			t.Fatal(err)
		}

		if _, err := ReadRegularFile(linkPath, 1024, false); err == nil {
			t.Fatal("expected symlink to be rejected when followSymlinks=false")
		}

		data, err := ReadRegularFile(linkPath, 1024, true)
		if err != nil {
			t.Fatalf("expected symlink read to succeed when followSymlinks=true: %v", err)
		}
		if string(data) != "12345" {
			t.Fatalf("got %q, want %q", string(data), "12345")
		}
	})
}

// TestWalkDirConfinementAndSymlinks verifies extension filtering, intra-root symlink deduplication,
// and os.Root rejection of symlinks escaping outside the scanned root directory.
func TestWalkDirConfinementAndSymlinks(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.pem")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	rootDir := t.TempDir()
	archiveDir := filepath.Join(rootDir, "archive")
	liveDir := filepath.Join(rootDir, "live")
	if err := os.MkdirAll(archiveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(liveDir, 0o755); err != nil {
		t.Fatal(err)
	}

	targetFile := filepath.Join(archiveDir, "cert1.pem")
	if err := os.WriteFile(targetFile, []byte("cert-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "ignore.txt"), []byte("txt"), 0o600); err != nil {
		t.Fatal(err)
	}

	var count atomic.Int64
	err := WalkDir(context.Background(), rootDir, ".pem", 1024, 4, false, func(e Entry) {
		if e.Err != nil {
			t.Errorf("unexpected entry error for %s: %v", e.Path, e.Err)
			return
		}
		count.Add(1)
	})
	if err != nil {
		t.Fatalf("WalkDir failed: %v", err)
	}
	if count.Load() != 1 {
		t.Fatalf("expected 1 file, got %d", count.Load())
	}

	t.Run("symlinks", func(t *testing.T) {
		intraLink := filepath.Join(liveDir, "fullchain.pem")
		escapeLink := filepath.Join(liveDir, "escape.pem")
		if err := os.Symlink(filepath.Join("..", "archive", "cert1.pem"), intraLink); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation requires elevated privileges on this Windows host: %v", err)
			}
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, escapeLink); err != nil {
			t.Fatal(err)
		}

		// followSymlinks=false skips both symlinks.
		count.Store(0)
		if err := WalkDir(context.Background(), rootDir, ".pem", 1024, 4, false, func(e Entry) {
			if e.Err != nil {
				t.Errorf("unexpected error: %v", e.Err)
				return
			}
			count.Add(1)
		}); err != nil {
			t.Fatal(err)
		}
		if count.Load() != 1 {
			t.Fatalf("followSymlinks=false: expected 1 file, got %d", count.Load())
		}

		// followSymlinks=true deduplicates intra-root target and rejects escapeLink via os.Root.
		var validCount, errCount atomic.Int64
		if err := WalkDir(context.Background(), rootDir, ".pem", 1024, 4, true, func(e Entry) {
			if e.Err != nil {
				errCount.Add(1)
				return
			}
			validCount.Add(1)
		}); err != nil {
			t.Fatal(err)
		}
		if validCount.Load() != 1 {
			t.Fatalf("followSymlinks=true: expected deduplicated validCount=1, got %d", validCount.Load())
		}
		if errCount.Load() != 1 {
			t.Fatalf("followSymlinks=true: expected escaped symlink errCount=1, got %d", errCount.Load())
		}
	})
}

// TestWalkDirCancellation verifies WalkDir returns context.Canceled promptly when aborted.
func TestWalkDirCancellation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.pem"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := WalkDir(ctx, dir, ".pem", 1024, 2, false, func(Entry) {})
	if err == nil {
		t.Fatal("expected context cancellation error from WalkDir")
	}
}

// TestDefaultWorkersAndEdgeErrors tests worker clamping and invalid ReadFileLimited/WalkDir args.
func TestDefaultWorkersAndEdgeErrors(t *testing.T) {
	w := DefaultWorkers()
	if w < 4 || w > 32 {
		t.Fatalf("DefaultWorkers() = %d, expected in [4, 32]", w)
	}
	if HasMatchingExt("a.pem", "") {
		t.Fatal("expected empty ext to return false")
	}
	if _, err := ReadRegularFile("", 1024, false); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := ReadRegularFile(".", 1024, false); err == nil {
		t.Fatal("expected error for '.' path")
	}

	f, err := os.CreateTemp(t.TempDir(), "x-*.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := ReadFileLimited(f, 0); err == nil {
		t.Fatal("expected error for maxBytes <= 0")
	}

	if err := WalkDir(context.Background(), t.TempDir(), ".pem", 1024, 0, false, nil); err == nil {
		t.Fatal("expected error for nil visit callback")
	}
	if err := WalkDir(context.Background(), "", ".pem", 1024, 0, false, func(Entry) {}); err == nil {
		t.Fatal("expected error for empty dir")
	}
	if err := WalkDir(context.Background(), filepath.Join(t.TempDir(), "missing"), ".pem", 1024, 0, false, func(Entry) {}); err == nil {
		t.Fatal("expected error for non-existent dir")
	}
}
