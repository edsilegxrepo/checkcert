// remote_test.go verifies remote target normalization, targets-file parsing, and TLS peer fetching.
//
// OBJECTIVES:
// Validate IPv4/IPv6/hostname parsing, comment/whitespace skipping in targets files, loopback
// TLS handshake certificate extraction, and VerifyLeafChain trust outcomes.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestParseTarget / TestParseTargetsList: Syntax normalization and malformed input rejection.
//   - TestFetchPeerCertificatesAndVerify: Live httptest TLS handshakes + post-handshake verification.
//
// TEST STRATEGY:
// Pairs table-driven parser tests (IPv6 brackets, explicit ports, scheme rejection, empty inputs)
// with real loopback TLS handshakes and synthetic failure paths (invalid timeout, closed port).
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

// --- 1. Target & Targets-List Parser Tests ---

// TestParseTarget verifies host, host:port, bare IPv6, and bracketed IPv6 parsing plus rejections.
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

// TestParseTargetsList verifies comment stripping, blank-line ignoring, and CRLF tolerance.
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

// --- 2. TLS Handshake & Chain Verification Tests ---

// TestFetchPeerCertificatesAndVerify verifies peer cert retrieval, custom-CA vs empty-pool
// verification, invalid timeouts, unreachable endpoints, nil chains, and oversized target lines.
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

	// Edge cases: invalid timeout, unreachable port, nil/empty cert chain, oversized target line.
	if _, err := FetchPeerCertificates(context.Background(), addr, host, "", 0); err == nil {
		t.Fatal("expected error for zero timeout")
	}
	if _, err := FetchPeerCertificates(context.Background(), "127.0.0.1:1", "127.0.0.1", "", 200*time.Millisecond); err == nil {
		t.Fatal("expected connection error on unused port")
	}
	if err := VerifyLeafChain(nil, host, pool, time.Now().UTC()); err == nil {
		t.Fatal("expected error for nil certs")
	}
	if _, err := ParseTargetsList([]byte(strings.Repeat("a", 70*1024))); err == nil {
		t.Fatal("expected scanner token too long error")
	}
}
