package checkcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTLSServerWithDates(t *testing.T, cn string, notBefore, notAfter time.Time) (*httptest.Server, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCheckTargetsExpiredUntrustedAndValid(t *testing.T) {
	now := time.Now().UTC()
	validSrv, validPEM := newTLSServerWithDates(t, "valid.local", now.Add(-24*time.Hour), now.Add(90*24*time.Hour))
	expiredSrv, _ := newTLSServerWithDates(t, "expired.local", now.Add(-90*24*time.Hour), now.Add(-48*time.Hour))

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, validPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool, err := LoadRootCAs(caPath, false)
	if err != nil {
		t.Fatalf("LoadRootCAs failed: %v", err)
	}

	validAddr := strings.TrimPrefix(validSrv.URL, "https://")
	expiredAddr := strings.TrimPrefix(expiredSrv.URL, "https://")

	targetsFile := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(targetsFile, []byte("# targets\n"+validAddr+"\n"+expiredAddr+"\nbad://target\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err := ReadTargetsFile(targetsFile, 1024*1024, false)
	if err != nil {
		t.Fatalf("ReadTargetsFile failed: %v", err)
	}

	opts := Options{
		ExpiringDays: 30,
		Workers:      2,
		Timeout:      5 * time.Second,
		RootCAs:      pool,
		Now:          func() time.Time { return now },
	}

	reports, err := CheckTargets(context.Background(), targets, opts)
	if err != nil {
		t.Fatalf("CheckTargets failed: %v", err)
	}
	if len(reports) != 3 {
		t.Fatalf("expected 3 reports, got %d: %+v", len(reports), reports)
	}

	byTarget := make(map[string]Report, len(reports))
	for _, r := range reports {
		byTarget[r.Target] = r
	}

	if got := byTarget[validAddr]; got.Status != StatusValid {
		t.Fatalf("valid target: got status=%s err=%q", got.Status, got.Error)
	}
	if got := byTarget[expiredAddr]; got.Status != StatusExpired || got.DaysToExpire >= 0 {
		t.Fatalf("expired target: got status=%s days=%d err=%q", got.Status, got.DaysToExpire, got.Error)
	}
	if got := byTarget["bad://target"]; got.Status != StatusInvalid {
		t.Fatalf("bad target: got status=%s", got.Status)
	}

	// Without RootCAs: valid dates on self-signed cert become StatusUntrusted (keeping HasDates=true).
	untrustedOpts := opts
	untrustedOpts.RootCAs = x509.NewCertPool()
	untrustedReports, err := CheckTargets(context.Background(), []string{validAddr}, untrustedOpts)
	if err != nil {
		t.Fatal(err)
	}
	if len(untrustedReports) != 1 || untrustedReports[0].Status != StatusUntrusted || !untrustedReports[0].HasDates {
		t.Fatalf("expected StatusUntrusted with HasDates=true, got: %+v", untrustedReports)
	}

	// With InsecureSkipVerify=true: self-signed cert with valid dates reports StatusValid.
	insecureOpts := untrustedOpts
	insecureOpts.InsecureSkipVerify = true
	insecureReports, err := CheckTargets(context.Background(), []string{validAddr}, insecureOpts)
	if err != nil {
		t.Fatal(err)
	}
	if len(insecureReports) != 1 || insecureReports[0].Status != StatusValid {
		t.Fatalf("expected StatusValid with InsecureSkipVerify=true, got: %+v", insecureReports)
	}
}

func TestStreamTargetsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := StreamTargets(ctx, []string{"127.0.0.1:443"}, DefaultOptions(), func(Report) {})
	if err == nil {
		t.Fatal("expected context cancellation error")
	}
}
