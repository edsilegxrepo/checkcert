// Package remote provides lightweight, bounded-timeout TLS peer certificate retrieval
// and post-handshake X.509 chain verification without protocol/cipher sweep duplication.
//
// OBJECTIVES:
// Capture remote peer certificate chains even when expired, self-signed, or mismatched,
// while respecting context deadlines and delegating deep protocol sweeps to tlstester.
//
// CORE COMPONENTS & DATA FLOW:
//   - ParseTarget / ParseTargetsList: Normalize IPv4/IPv6/hostname inputs (default :443).
//   - FetchPeerCertificates: DialContext + tls.Client + HandshakeContext (MinVersion TLS 1.2).
//   - VerifyLeafChain: Post-handshake x509.VerifyOptions validation against Roots + intermediates.
package remote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const defaultHTTPSPort = "443"

// --- 1. Target Parsing ---

// ParseTarget validates and normalizes a remote host[:port] target into a dial address and host.
// Bare hostnames and bare IPv4/IPv6 addresses default to port 443.
func ParseTarget(raw string) (addr, host string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("target cannot be empty")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/\\ \t\r\n?#") {
		return "", "", fmt.Errorf("invalid target %q: expected host[:port]", raw)
	}

	// Bracketed IPv6 without port: [::1]
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if net.ParseIP(inner) == nil {
			return "", "", fmt.Errorf("invalid IPv6 target %q", raw)
		}
		return net.JoinHostPort(inner, defaultHTTPSPort), inner, nil
	}

	// Bare IPv4 or bare IPv6 without port.
	if ip := net.ParseIP(s); ip != nil {
		return net.JoinHostPort(s, defaultHTTPSPort), s, nil
	}

	h, p, splitErr := net.SplitHostPort(s)
	if splitErr == nil {
		if h == "" {
			return "", "", fmt.Errorf("missing host in target %q", raw)
		}
		portNum, convErr := strconv.Atoi(p)
		if convErr != nil || portNum < 1 || portNum > 65535 {
			return "", "", fmt.Errorf("invalid port %q in target %q", p, raw)
		}
		return net.JoinHostPort(h, p), h, nil
	}

	if strings.Contains(s, ":") {
		return "", "", fmt.Errorf("invalid target %q: %w", raw, splitErr)
	}
	return net.JoinHostPort(s, defaultHTTPSPort), s, nil
}

// FetchPeerCertificates performs a single TLS handshake with timeout to capture the peer's
// presented certificate chain (including expired or self-signed certificates).
//
// --- 2. TLS Handshake & Chain Verification ---
func FetchPeerCertificates(
	ctx context.Context,
	addr string,
	host string,
	serverNameOverride string,
	timeout time.Duration,
) ([]*x509.Certificate, error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("timeout must be positive, got %s", timeout)
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	sni := strings.TrimSpace(serverNameOverride)
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}

	tlsCfg := &tls.Config{ // nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		// Intentional: verify chain post-handshake so expired/untrusted peer certs are still
		// captured and evaluated for expiration dates and SAN/CN alerting.
		InsecureSkipVerify: true, // #nosec G402
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		return nil, err
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("peer presented no certificates")
	}
	return state.PeerCertificates, nil
}

// VerifyLeafChain verifies certs[0] against verifyHost and rootCAs using certs[1:] as intermediates.
func VerifyLeafChain(certs []*x509.Certificate, verifyHost string, rootCAs *x509.CertPool, now time.Time) error {
	if len(certs) == 0 || certs[0] == nil {
		return errors.New("missing leaf certificate")
	}

	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		if c != nil {
			intermediates.AddCert(c)
		}
	}

	opts := x509.VerifyOptions{
		DNSName:       strings.TrimSpace(verifyHost),
		Intermediates: intermediates,
		Roots:         rootCAs,
		CurrentTime:   now,
	}
	_, err := certs[0].Verify(opts)
	return err
}

// ParseTargetsList extracts non-empty, non-comment target entries from a line-delimited list.
//
// --- 3. Target List Ingestion ---
func ParseTargetsList(data []byte) ([]string, error) {
	var targets []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan targets list: %w", err)
	}
	return targets, nil
}
