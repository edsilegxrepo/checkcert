package checkcert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustGenerateCert(t *testing.T, cn string, notBefore, notAfter time.Time, dns []string, ips []net.IP, uris []*url.URL, emails []string) ([]byte, []byte, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Test Org"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
		URIs:                  uris,
		EmailAddresses:        emails,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	return der, append(keyPEM, pemBytes...), cert
}

func TestParseCertificates(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	der1, keyAndCert1, _ := mustGenerateCert(t, "leaf.example.com", now.Add(-24*time.Hour), now.Add(60*24*time.Hour), nil, nil, nil, nil)
	_, keyAndCert2, _ := mustGenerateCert(t, "ca.example.com", now.Add(-48*time.Hour), now.Add(-time.Hour), nil, nil, nil, nil)

	// Combined PRIVATE KEY + CERTIFICATE bundle (key appears first).
	certs, err := ParseCertificates(keyAndCert1, ".pem")
	if err != nil {
		t.Fatalf("combined key+cert PEM failed: %v", err)
	}
	if len(certs) != 1 || certs[0].Subject.CommonName != "leaf.example.com" {
		t.Fatalf("unexpected parsed certs: %+v", certs)
	}

	// Multi-cert bundle containing expired intermediate.
	bundle := append(keyAndCert1, keyAndCert2...)
	certs, err = ParseCertificates(bundle, ".pem")
	if err != nil {
		t.Fatalf("multi-cert bundle failed: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs in bundle, got %d", len(certs))
	}

	// DER fallback on .der/.crt when no PEM marker present.
	certs, err = ParseCertificates(der1, ".crt")
	if err != nil || len(certs) != 1 {
		t.Fatalf("DER fallback on .crt failed: certs=%d err=%v", len(certs), err)
	}

	// Corrupt PEM on .crt must NOT fall back to misleading DER error.
	_, err = ParseCertificates([]byte("-----BEGIN CERTIFICATE-----\nnot-base64!!!\n-----END CERTIFICATE-----\n"), ".crt")
	if err == nil || strings.Contains(err.Error(), "DER") {
		t.Fatalf("expected PEM error without DER fallback, got: %v", err)
	}

	// Key-only PEM.
	keyOnly := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("secret-bytes")})
	_, err = ParseCertificates(keyOnly, ".pem")
	if err == nil || !strings.Contains(err.Error(), "no CERTIFICATE blocks") {
		t.Fatalf("expected no CERTIFICATE blocks error, got: %v", err)
	}

	// Empty file.
	if _, err := ParseCertificates(nil, ".pem"); err == nil {
		t.Fatal("expected error for empty data")
	}

	// Truncated second certificate block after a valid first certificate must error.
	truncatedBundle := append(append([]byte{}, keyAndCert1...), []byte("\n-----BEGIN CERTIFICATE-----\ntruncated")...)
	if _, err := ParseCertificates(truncatedBundle, ".pem"); err == nil || !strings.Contains(err.Error(), "malformed or truncated") {
		t.Fatalf("expected truncated block error, got: %v", err)
	}
}

func TestEvaluateCertificatesClockAndBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	fixed := func() time.Time { return now }

	_, _, futureCert := mustGenerateCert(t, "future.example.com", now.Add(24*time.Hour), now.Add(90*24*time.Hour), nil, nil, nil, nil)
	_, _, expired12h := mustGenerateCert(t, "expired12h.example.com", now.Add(-30*24*time.Hour), now.Add(-12*time.Hour), nil, nil, nil, nil)
	_, _, expiring23h := mustGenerateCert(t, "exp23h.example.com", now.Add(-30*24*time.Hour), now.Add(23*time.Hour), nil, nil, nil, nil)
	_, _, valid30d12h := mustGenerateCert(t, "valid30d12h.example.com", now.Add(-30*24*time.Hour), now.Add(30*24*time.Hour+12*time.Hour), nil, nil, nil, nil)
	_, _, sanOnly := mustGenerateCert(t, "", now.Add(-24*time.Hour), now.Add(100*24*time.Hour), []string{"san.example.com"}, []net.IP{net.ParseIP("127.0.0.1")}, nil, nil)

	opts := Options{ExpiringDays: 30, Now: fixed}
	reports := EvaluateCertificates("bundle.pem", []*x509.Certificate{
		futureCert,
		expired12h,
		expiring23h,
		valid30d12h,
		sanOnly,
	}, opts)

	if len(reports) != 5 {
		t.Fatalf("expected 5 reports, got %d", len(reports))
	}

	if reports[0].Status != StatusNotYetValid {
		t.Fatalf("report[0] status = %s, want %s", reports[0].Status, StatusNotYetValid)
	}
	if reports[1].Status != StatusExpired || reports[1].DaysToExpire != -1 {
		t.Fatalf("report[1] = (%s, %d), want (Expired, -1)", reports[1].Status, reports[1].DaysToExpire)
	}
	if reports[2].Status != StatusExpiring || reports[2].DaysToExpire != 0 {
		t.Fatalf("report[2] = (%s, %d), want (Expiring, 0)", reports[2].Status, reports[2].DaysToExpire)
	}
	if reports[3].Status != StatusValid || reports[3].DaysToExpire != 30 {
		t.Fatalf("report[3] = (%s, %d), want (Valid, 30)", reports[3].Status, reports[3].DaysToExpire)
	}
	if reports[4].CommonName != "san.example.com" {
		t.Fatalf("report[4] CommonName = %q, want %q", reports[4].CommonName, "san.example.com")
	}
	if reports[4].BundleIndex != 5 || reports[4].BundleTotal != 5 {
		t.Fatalf("expected bundle index 5/5, got %d/%d", reports[4].BundleIndex, reports[4].BundleTotal)
	}
}

func TestCheckFileAndCheckDir(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	_, pemBytes, _ := mustGenerateCert(t, "app.example.com", now.Add(-24*time.Hour), now.Add(45*24*time.Hour), nil, nil, nil, nil)

	dir := t.TempDir()
	certPath := filepath.Join(dir, "APP.PEM")
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		ExpiringDays: 30,
		Ext:          "pem",
		MaxFileSize:  1024 * 1024,
		Now:          func() time.Time { return now },
	}

	fileReports := CheckFile(context.Background(), certPath, opts)
	if len(fileReports) != 1 || fileReports[0].Status != StatusValid {
		t.Fatalf("CheckFile unexpected reports: %+v", fileReports)
	}

	dirReports, err := CheckDir(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("CheckDir failed: %v", err)
	}
	if len(dirReports) != 1 || dirReports[0].Status != StatusValid {
		t.Fatalf("CheckDir unexpected reports: %+v", dirReports)
	}

	// Overflow threshold check.
	badOpts := opts
	badOpts.ExpiringDays = MaxExpiringDays + 1
	if _, err := CheckDir(context.Background(), dir, badOpts); err == nil {
		t.Fatal("expected error when ExpiringDays exceeds MaxExpiringDays")
	}
}

func TestWriteReportAndSummarize(t *testing.T) {
	reports := []Report{
		{Target: "bundle.pem", BundleIndex: 1, BundleTotal: 2, CommonName: "leaf", Issuer: "ca", Status: StatusValid, Expiration: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), DaysToExpire: 365, HasDates: true},
		{Target: "bundle.pem", BundleIndex: 2, BundleTotal: 2, CommonName: "ca", Issuer: "ca", Status: StatusExpiring, Expiration: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), DaysToExpire: 10, HasDates: true},
		{Target: "bad.pem", Status: StatusInvalid, Error: "invalid"},
	}

	sum := Summarize(reports)
	if sum.Total != 3 || sum.Valid != 1 || sum.Expiring != 1 || sum.Invalid != 1 {
		t.Fatalf("unexpected Summary: %+v", sum)
	}

	var buf bytes.Buffer
	if err := WriteReport(&buf, reports, FormatOptions{Format: FormatTable, ShowHeader: true}); err != nil {
		t.Fatalf("WriteReport failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "bundle.pem [1/2]") || !strings.Contains(out, "bundle.pem [2/2]") {
		t.Fatalf("expected bundle indices in table output:\n%s", out)
	}

	if err := WriteReport(nil, reports, FormatOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if err := WriteReport(&buf, reports, FormatOptions{Format: Format("xml")}); err == nil {
		t.Fatal("expected error for unsupported format")
	}
}
