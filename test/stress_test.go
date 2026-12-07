//go:build stress

// stress_test.go executes high-volume concurrency and throughput tests against local directory scanning.
//
// OBJECTIVES:
// Validate bounded-memory, deadlock-free, race-clean performance when scanning 200 PEM files
// in parallel and streaming output records concurrently via StreamDir and NewNDJSONStreamWriter.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestHighVolumeConcurrencyStress: Generates 200 ephemeral ECDSA PEMs across 10 subdirs,
//     drives 8 concurrent callers x 4 iterations with 8 workers into concurrent NDJSON writers.
//
// TEST STRATEGY:
// Designed to run under `-race` in t.TempDir() so worker-pool synchronization, os.Root handle reuse,
// and streaming counters are stressed without polluting the workspace.
package test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edsilegxrepo/checkcert"
)

// --- 1. High-Volume Concurrency Stress Test ---

// TestHighVolumeConcurrencyStress scans 200 generated ECDSA certificates concurrently via StreamDir.
func TestHighVolumeConcurrencyStress(t *testing.T) {
	const (
		totalFiles = 200
		callers    = 8
		iterations = 4
	)

	now := time.Now().UTC()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "stress.example.com"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		DNSNames:     []string{"stress.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	dir := t.TempDir()
	for i := range totalFiles {
		sub := filepath.Join(dir, fmt.Sprintf("shard-%02d", i%10))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("cert-%03d.pem", i)), pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	opts := checkcert.DefaultOptions()
	opts.Workers = 8

	var errCount atomic.Int64
	var wg sync.WaitGroup
	wg.Add(callers)
	for range callers {
		go func() {
			defer wg.Done()
			for range iterations {
				var buf bytes.Buffer
				emitLine, wErr := checkcert.NewNDJSONStreamWriter(&buf)
				if wErr != nil {
					errCount.Add(1)
					return
				}
				var count int
				err := checkcert.StreamDir(ctx, dir, opts, func(r checkcert.Report) {
					count++
					if e := emitLine(r); e != nil {
						errCount.Add(1)
					}
				})
				if err != nil || count != totalFiles {
					errCount.Add(1)
					return
				}
			}
		}()
	}
	wg.Wait()

	if n := errCount.Load(); n > 0 {
		t.Fatalf("stress run encountered %d errors", n)
	}
}
