package checkcert

import (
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
	"testing"
	"time"
)

func generateBenchmarkPEM(b *testing.B, count int) ([]byte, []*x509.Certificate) {
	b.Helper()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}

	var payload []byte
	var certs []*x509.Certificate
	for i := range count {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: fmt.Sprintf("bench-%d.example.com", i)},
			NotBefore:    now.Add(-24 * time.Hour),
			NotAfter:     now.Add(90 * 24 * time.Hour),
			DNSNames:     []string{fmt.Sprintf("bench-%d.example.com", i)},
		}
		der, createErr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if createErr != nil {
			b.Fatal(createErr)
		}
		c, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			b.Fatal(parseErr)
		}
		certs = append(certs, c)
		payload = append(payload, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return payload, certs
}

func BenchmarkParseCertificatesSingle(b *testing.B) {
	payload, _ := generateBenchmarkPEM(b, 1)
	for b.Loop() {
		certs, err := ParseCertificates(payload, ".pem")
		if err != nil || len(certs) != 1 {
			b.Fatalf("unexpected parse result: len=%d err=%v", len(certs), err)
		}
	}
}

func BenchmarkParseCertificatesBundle10(b *testing.B) {
	payload, _ := generateBenchmarkPEM(b, 10)
	for b.Loop() {
		certs, err := ParseCertificates(payload, ".pem")
		if err != nil || len(certs) != 10 {
			b.Fatalf("unexpected parse result: len=%d err=%v", len(certs), err)
		}
	}
}

func BenchmarkEvaluateCertificates(b *testing.B) {
	_, certs := generateBenchmarkPEM(b, 10)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	opts := Options{ExpiringDays: 30, Now: func() time.Time { return now }}
	for b.Loop() {
		reports := EvaluateCertificates("bundle.pem", certs, opts)
		if len(reports) != 10 {
			b.Fatalf("expected 10 reports, got %d", len(reports))
		}
	}
}

func BenchmarkCheckDir100(b *testing.B) {
	payload, _ := generateBenchmarkPEM(b, 1)
	dir := b.TempDir()
	for i := range 100 {
		sub := filepath.Join(dir, fmt.Sprintf("svc-%02d", i%10))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("cert-%03d.pem", i)), payload, 0o600); err != nil {
			b.Fatal(err)
		}
	}

	opts := DefaultOptions()
	for b.Loop() {
		reports, err := CheckDir(context.Background(), dir, opts)
		if err != nil || len(reports) != 100 {
			b.Fatalf("expected 100 reports, got %d err=%v", len(reports), err)
		}
	}
}
