package safefs

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func BenchmarkWalkDir100(b *testing.B) {
	dir := b.TempDir()
	payload := []byte("-----BEGIN CERTIFICATE-----\nbenchmark\n-----END CERTIFICATE-----\n")
	for i := range 100 {
		sub := filepath.Join(dir, fmt.Sprintf("dir-%02d", i%10))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("item-%03d.pem", i)), payload, 0o600); err != nil {
			b.Fatal(err)
		}
	}

	for b.Loop() {
		var count atomic.Int64
		err := WalkDir(context.Background(), dir, ".pem", DefaultMaxFileSize, DefaultWorkers(), false, func(e Entry) {
			if e.Err != nil {
				b.Errorf("unexpected walk entry error: %v", e.Err)
				return
			}
			clear(e.Data)
			count.Add(1)
		})
		if err != nil || count.Load() != 100 {
			b.Fatalf("expected 100 entries, got %d err=%v", count.Load(), err)
		}
	}
}
