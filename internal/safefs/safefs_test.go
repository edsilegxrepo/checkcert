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
