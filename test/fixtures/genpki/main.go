// Package main generates real X.509 PKI artifacts (Root CA, Intermediate CA, valid/expiring/
// expired/untrusted leaf certs, combined key+cert PEMs, DER files) and an nginx TLS config
// inside the E2E Docker Compose named volume.
//
// OBJECTIVES:
// Provision an authentic multi-tier PKI hierarchy and nginx multi-vHost TLS listener config
// inside an isolated Docker volume so E2E integration tests require zero repo-committed secrets.
//
// CORE COMPONENTS & DATA FLOW:
//   - generate -> createCA / createLeaf -> writePair: Builds RootCA -> IntermediateCA -> 4 leaves.
//   - writeFile(nginx.conf): Configures HTTPS ports 8443/8444/8445/8446 plus HTTP 8080 /healthz.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// --- 1. Generator Entrypoint & PKI / Nginx Provisioning ---

// main parses the -out volume root and generates PKI artifacts and nginx configuration.
func main() {
	outDir := flag.String("out", "/e2e", "Output root inside Docker volume")
	flag.Parse()

	if err := generate(*outDir); err != nil {
		fmt.Fprintln(os.Stderr, "genpki error:", err)
		os.Exit(1)
	}
}

// generate creates the full Root -> Intermediate -> Leaf PKI hierarchy, local scan fixtures,
// and multi-port nginx TLS configuration under outDir.
func generate(outDir string) error {
	pkiDir := filepath.Join(outDir, "pki")
	nginxDir := filepath.Join(outDir, "nginx")
	for _, d := range []string{
		filepath.Join(pkiDir, "archive"),
		filepath.Join(pkiDir, "live"),
		nginxDir,
	} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}

	now := time.Now().UTC()

	// 1. Root CA
	rootCert, rootDER, rootKey, err := createCA("E2E Root CA", now.Add(-48*time.Hour), now.Add(3650*24*time.Hour), nil, nil)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(pkiDir, "ca.crt"), encodePEM("CERTIFICATE", rootDER)); err != nil {
		return err
	}

	// 2. Intermediate CA signed by Root CA
	interCert, interDER, interKey, err := createCA("E2E Intermediate CA", now.Add(-24*time.Hour), now.Add(1825*24*time.Hour), rootCert, rootKey)
	if err != nil {
		return err
	}
	interPEM := encodePEM("CERTIFICATE", interDER)

	// 3. Valid Leaf (365 days) signed by Intermediate CA
	validDER, validKeyPEM, err := createLeaf("valid.e2e.local", now.Add(-24*time.Hour), now.Add(365*24*time.Hour), interCert, interKey)
	if err != nil {
		return err
	}
	validChain := append(encodePEM("CERTIFICATE", validDER), interPEM...)
	if err := writePair(pkiDir, "valid", validChain, validKeyPEM); err != nil {
		return err
	}
	// Combined key + cert PEM + DER + symlink fixture for local scanning tests
	if err := writeFile(filepath.Join(pkiDir, "archive", "combined.pem"), append(append([]byte{}, validKeyPEM...), validChain...)); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(pkiDir, "valid.der.crt"), validDER); err != nil {
		return err
	}
	_ = os.Symlink("../archive/combined.pem", filepath.Join(pkiDir, "live", "combined.pem"))

	// 4. Expiring Leaf (10 days) signed by Intermediate CA
	expiringDER, expiringKeyPEM, err := createLeaf("expiring.e2e.local", now.Add(-24*time.Hour), now.Add(10*24*time.Hour), interCert, interKey)
	if err != nil {
		return err
	}
	expiringChain := append(encodePEM("CERTIFICATE", expiringDER), interPEM...)
	if err := writePair(pkiDir, "expiring", expiringChain, expiringKeyPEM); err != nil {
		return err
	}

	// 5. Expired Leaf (expired 10 days ago) signed by Intermediate CA
	expiredDER, expiredKeyPEM, err := createLeaf("expired.e2e.local", now.Add(-40*24*time.Hour), now.Add(-10*24*time.Hour), interCert, interKey)
	if err != nil {
		return err
	}
	if err := writePair(pkiDir, "expired", encodePEM("CERTIFICATE", expiredDER), expiredKeyPEM); err != nil {
		return err
	}

	// 6. Untrusted Self-Signed Leaf (valid dates, not signed by Root CA)
	untrustedDER, untrustedKeyPEM, err := createLeaf("untrusted.e2e.local", now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil)
	if err != nil {
		return err
	}
	if err := writePair(pkiDir, "untrusted", encodePEM("CERTIFICATE", untrustedDER), untrustedKeyPEM); err != nil {
		return err
	}

	// 7. Nginx configuration serving all 4 TLS scenarios + HTTP healthcheck
	nginxConf := `worker_processes 1;
pid /tmp/nginx.pid;
events { worker_connections 128; }
http {
  access_log off;
  error_log /dev/stderr warn;
  client_body_temp_path /tmp/nginx_body;
  proxy_temp_path /tmp/nginx_proxy;
  fastcgi_temp_path /tmp/nginx_fastcgi;
  uwsgi_temp_path /tmp/nginx_uwsgi;
  scgi_temp_path /tmp/nginx_scgi;

  server {
    listen 8080;
    location = /healthz { return 200 "ok\n"; }
  }
  server {
    listen 8443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /e2e/pki/valid.pem;
    ssl_certificate_key /e2e/pki/valid.key;
    location = /healthz { return 200 "valid\n"; }
  }
  server {
    listen 8444 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /e2e/pki/expiring.pem;
    ssl_certificate_key /e2e/pki/expiring.key;
    location = /healthz { return 200 "expiring\n"; }
  }
  server {
    listen 8445 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /e2e/pki/expired.pem;
    ssl_certificate_key /e2e/pki/expired.key;
    location = /healthz { return 200 "expired\n"; }
  }
  server {
    listen 8446 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /e2e/pki/untrusted.pem;
    ssl_certificate_key /e2e/pki/untrusted.key;
    location = /healthz { return 200 "untrusted\n"; }
  }
}
`
	return writeFile(filepath.Join(nginxDir, "nginx.conf"), []byte(nginxConf))
}

// --- 2. X.509 Certificate Signers & File Helpers ---

// createCA generates an ECDSA P-256 CA certificate (self-signed root if parent is nil).
func createCA(cn string, notBefore, notAfter time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, []byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"checkcert-e2e"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	signer := tmpl
	signerKey := key
	if parent != nil && parentKey != nil {
		signer = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		return nil, nil, nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return parsed, der, key, nil
}

// createLeaf generates an ECDSA P-256 leaf server certificate signed by parent with localhost SANs.
func createLeaf(cn string, notBefore, notAfter time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"checkcert-e2e"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	signer := tmpl
	signerKey := key
	if parent != nil && parentKey != nil {
		signer = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return der, encodePEM("PRIVATE KEY", pkcs8), nil
}

// encodePEM encodes DER bytes into a PEM block of blockType.
func encodePEM(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

// writePair writes <name>.pem and <name>.key inside dir.
func writePair(dir, name string, certPEM, keyPEM []byte) error {
	if err := writeFile(filepath.Join(dir, name+".pem"), certPEM); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, name+".key"), keyPEM)
}

// writeFile writes data with owner-only read/write permissions (0600) for container PKI fixtures.
func writeFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}
