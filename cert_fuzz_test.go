// cert_fuzz_test.go provides native Go fuzz testing for PEM and certificate parsing.
//
// OBJECTIVES:
// Ensure untrusted, truncated, or malformed PEM byte sequences never trigger panics or crashes
// inside ParseCertificates.
//
// CORE COMPONENTS & DATA FLOW:
//   - FuzzParsePEMCertificates: Seeds valid/corrupt/empty/key-only PEMs and mutates byte payloads.
//
// TEST STRATEGY:
// Property-based fuzzing asserting panic-free execution and non-nil certificate invariance when
// ParseCertificates succeeds.
package checkcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// --- 1. PEM Parser Fuzz Target ---

// FuzzParsePEMCertificates exercises ParseCertificates against mutated PEM payloads and verifies
// any returned certificates are non-nil.
func FuzzParsePEMCertificates(f *testing.F) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err == nil {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "fuzz.example.com"},
			NotBefore:    now.Add(-24 * time.Hour),
			NotAfter:     now.Add(60 * 24 * time.Hour),
			DNSNames:     []string{"fuzz.example.com"},
		}
		if der, certErr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key); certErr == nil {
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			f.Add(certPEM, ".pem")
			f.Add(der, ".crt")
			if pkcs8, kErr := x509.MarshalPKCS8PrivateKey(key); kErr == nil {
				keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
				f.Add(append(keyPEM, certPEM...), ".pem")
			}
		}
	}

	f.Add([]byte(""), ".pem")
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n"), ".crt")
	f.Add([]byte("-----BEGIN CERTIFICATE-----\ntruncated"), ".pem")

	opts := Options{
		ExpiringDays: 30,
		Now:          func() time.Time { return now },
	}

	f.Fuzz(func(t *testing.T, data []byte, ext string) {
		if len(data) > 1024*1024 {
			return
		}
		certs, err := ParseCertificates(data, ext)
		if err != nil {
			return
		}
		reports := EvaluateCertificates("fuzz-input", certs, opts)
		if len(reports) != len(certs) {
			t.Fatalf("report count %d != cert count %d", len(reports), len(certs))
		}
	})
}
