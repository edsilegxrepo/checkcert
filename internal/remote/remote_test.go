package remote

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in       string
		wantAddr string
		wantHost string
		wantErr  bool
	}{
		{in: "example.com", wantAddr: "example.com:443", wantHost: "example.com"},
		{in: "example.com:8443", wantAddr: "example.com:8443", wantHost: "example.com"},
		{in: "127.0.0.1", wantAddr: "127.0.0.1:443", wantHost: "127.0.0.1"},
		{in: "127.0.0.1:9443", wantAddr: "127.0.0.1:9443", wantHost: "127.0.0.1"},
		{in: "[::1]", wantAddr: "[::1]:443", wantHost: "::1"},
		{in: "[::1]:8443", wantAddr: "[::1]:8443", wantHost: "::1"},
		{in: "2001:db8::1", wantAddr: "[2001:db8::1]:443", wantHost: "2001:db8::1"},
		{in: "", wantErr: true},
		{in: "https://example.com", wantErr: true},
		{in: "example.com/path", wantErr: true},
		{in: ":443", wantErr: true},
		{in: "example.com:0", wantErr: true},
		{in: "example.com:70000", wantErr: true},
		{in: "example.com:abc", wantErr: true},
	}

	for _, tc := range tests {
		addr, host, err := ParseTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseTarget(%q): expected error, got addr=%q host=%q", tc.in, addr, host)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseTarget(%q): unexpected error: %v", tc.in, err)
		}
		if addr != tc.wantAddr || host != tc.wantHost {
			t.Fatalf("ParseTarget(%q) = (%q, %q), want (%q, %q)", tc.in, addr, host, tc.wantAddr, tc.wantHost)
		}
	}
}

func TestParseTargetsList(t *testing.T) {
	raw := []byte("\n# comment line\r\n  a.example.com \r\n\t\nb.example.com:8443\n")
	got, err := ParseTargetsList(raw)
	if err != nil {
		t.Fatalf("ParseTargetsList failed: %v", err)
	}
	if len(got) != 2 || got[0] != "a.example.com" || got[1] != "b.example.com:8443" {
		t.Fatalf("unexpected targets: %#v", got)
	}
}

func TestFetchPeerCertificatesAndVerify(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	rawAddr := strings.TrimPrefix(srv.URL, "https://")
	addr, host, err := ParseTarget(rawAddr)
	if err != nil {
		t.Fatalf("ParseTarget failed: %v", err)
	}

	certs, err := FetchPeerCertificates(context.Background(), addr, host, "", 5*time.Second)
	if err != nil {
		t.Fatalf("FetchPeerCertificates failed: %v", err)
	}
	if len(certs) == 0 {
		t.Fatal("expected at least 1 peer certificate")
	}

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	if err := VerifyLeafChain(certs, host, pool, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyLeafChain with server root failed: %v", err)
	}

	// Empty pool should fail trust verification.
	emptyPool := x509.NewCertPool()
	if err := VerifyLeafChain(certs, host, emptyPool, time.Now().UTC()); err == nil {
		t.Fatal("expected untrusted error with empty root pool")
	}
}
