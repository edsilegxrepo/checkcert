// cert.go implements local PEM/DER certificate parsing, atomic UTC expiration math,
// SAN identity fallbacks, and bounded concurrent local file/directory auditing.
//
// OBJECTIVES:
// Safely extract and evaluate every certificate in single files, combined key+cert PEMs,
// multi-certificate bundles, and directory trees while zeroing sensitive temporary buffers.
//
// CORE COMPONENTS & DATA FLOW:
//   - ParseCertificates: Loops pem.Decode over rest (skipping private keys) with safe DER fallback.
//   - EvaluateCertificates: Computes NotBefore/NotAfter statuses using a single UTC timestamp.
//   - CheckFile / StreamDir / CheckDir: Bridges safefs bounded I/O to a serialized emit collector.
package checkcert

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edsilegxrepo/checkcert/internal/safefs"
)

// --- 1. Option Validation & PEM/DER Parsing ---

// validateCommon checks expiration threshold and size bounds, returning resolved size and clock.
func (o Options) validateCommon() (int64, func() time.Time, error) {
	if o.ExpiringDays < 0 || o.ExpiringDays > MaxExpiringDays {
		return 0, nil, fmt.Errorf("days threshold must be between 0 and %d, got %d", MaxExpiringDays, o.ExpiringDays)
	}
	maxSize := o.MaxFileSize
	if maxSize == 0 {
		maxSize = safefs.DefaultMaxFileSize
	}
	if maxSize < 0 {
		return 0, nil, fmt.Errorf("max file size must be positive, got %d", maxSize)
	}
	nowFn := o.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return maxSize, nowFn, nil
}

// ParseCertificates extracts all X.509 certificates from a PEM payload (skipping non-certificate
// blocks such as private keys) or falls back to DER parsing for .der/.cer/.crt files without PEM markers.
func ParseCertificates(data []byte, ext string) ([]*x509.Certificate, error) {
	if len(data) == 0 {
		return nil, errors.New("empty file")
	}

	var (
		certs      []*x509.Certificate
		blockCount int
	)

	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			// Guard against truncated certificate blocks hidden after earlier valid certs;
			// benign trailing comments outside PEM blocks remain tolerated.
			if bytes.Contains(rest, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, fmt.Errorf("malformed or truncated certificate block #%d", len(certs)+1)
			}
			break
		}
		blockCount++
		if block.Type != "CERTIFICATE" {
			// Silently skip non-certificate blocks (e.g., PRIVATE KEY) without exposing key data.
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("could not parse certificate #%d: %w", len(certs)+1, err)
		}
		certs = append(certs, cert)
	}

	if len(certs) > 0 {
		return certs, nil
	}

	if blockCount == 0 && !bytes.Contains(data, []byte("-----BEGIN")) && isDERExtension(ext) {
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, fmt.Errorf("could not parse DER certificate: %w", err)
		}
		return []*x509.Certificate{cert}, nil
	}

	if blockCount > 0 {
		return nil, errors.New("PEM file contains no CERTIFICATE blocks")
	}
	return nil, errors.New("not a valid PEM certificate")
}

// isDERExtension restricts raw DER fallback to standard binary certificate extensions.
func isDERExtension(ext string) bool {
	switch strings.ToLower(strings.TrimSpace(ext)) {
	case ".der", ".cer", ".crt":
		return true
	default:
		return false
	}
}

// --- 2. Certificate Evaluation & Identity Extraction ---

// EvaluateCertificates evaluates expiration and validity metadata for one or more parsed certificates
// associated with target using a single atomic timestamp.
func EvaluateCertificates(target string, certs []*x509.Certificate, opts Options) []Report {
	if len(certs) == 0 {
		return []Report{{
			Target: target,
			Status: StatusInvalid,
			Error:  "no certificates to evaluate",
		}}
	}

	_, nowFn, err := opts.validateCommon()
	if err != nil {
		return []Report{{
			Target: target,
			Status: StatusInvalid,
			Error:  err.Error(),
		}}
	}

	now := nowFn().UTC()
	cutoff := now.AddDate(0, 0, opts.ExpiringDays)
	total := len(certs)
	reports := make([]Report, 0, total)

	for i, cert := range certs {
		if cert == nil {
			reports = append(reports, Report{
				Target:      target,
				BundleIndex: i + 1,
				BundleTotal: total,
				Status:      StatusInvalid,
				Error:       "nil certificate",
			})
			continue
		}

		// Capture atomic UTC bounds and floor remaining whole days to avoid premature truncation.
		notBefore := cert.NotBefore.UTC()
		notAfter := cert.NotAfter.UTC()
		daysToExpire := int(math.Floor(notAfter.Sub(now).Hours() / 24))

		status := StatusValid
		switch {
		case now.Before(notBefore):
			status = StatusNotYetValid
		case now.After(notAfter):
			status = StatusExpired
		case !notAfter.After(cutoff):
			status = StatusExpiring
		}

		// Resolve display identity: Subject.CommonName -> first SAN -> Subject DN string.
		sans := collectSANs(cert)
		cn := cert.Subject.CommonName
		if cn == "" {
			if len(sans) > 0 {
				cn = sans[0]
			} else {
				cn = cert.Subject.String()
			}
		}

		issuer := cert.Issuer.CommonName
		if issuer == "" {
			issuer = cert.Issuer.String()
		}

		reports = append(reports, Report{
			Target:       target,
			BundleIndex:  i + 1,
			BundleTotal:  total,
			CommonName:   cn,
			SANs:         sans,
			Issuer:       issuer,
			Status:       status,
			NotBefore:    notBefore,
			Expiration:   notAfter,
			DaysToExpire: daysToExpire,
			HasDates:     true,
		})
	}

	return reports
}

// collectSANs flattens DNS, IP, URI, and Email SAN entries in deterministic order.
func collectSANs(cert *x509.Certificate) []string {
	total := len(cert.DNSNames) + len(cert.IPAddresses) + len(cert.URIs) + len(cert.EmailAddresses)
	if total == 0 {
		return nil
	}
	sans := make([]string, 0, total)
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	for _, u := range cert.URIs {
		sans = append(sans, u.String())
	}
	sans = append(sans, cert.EmailAddresses...)
	return sans
}

// --- 3. Local File & Directory Runners ---

// CheckFile reads and evaluates a single certificate file safely.
func CheckFile(ctx context.Context, path string, opts Options) []Report {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if err := ctx.Err(); err != nil {
		return []Report{{Target: cleanPath, Status: StatusInvalid, Error: err.Error()}}
	}

	maxSize, nowFn, err := opts.validateCommon()
	if err != nil {
		return []Report{{Target: cleanPath, Status: StatusInvalid, Error: err.Error()}}
	}
	opts.Now = fixedClock(nowFn().UTC())

	data, readErr := safefs.ReadRegularFile(cleanPath, maxSize, opts.FollowSymlinks)
	if readErr != nil {
		return []Report{{Target: cleanPath, Status: StatusInvalid, Error: formatPathError(cleanPath, readErr)}}
	}
	defer clear(data)

	certs, parseErr := ParseCertificates(data, filepath.Ext(cleanPath))
	if parseErr != nil {
		return []Report{{Target: cleanPath, Status: StatusInvalid, Error: formatPathError(cleanPath, parseErr)}}
	}

	return EvaluateCertificates(cleanPath, certs, opts)
}

// StreamDir recursively checks certificate files under dir and invokes emit for each Report.
func StreamDir(ctx context.Context, dir string, opts Options, emit func(Report)) error {
	if emit == nil {
		return errors.New("emit callback cannot be nil")
	}

	maxSize, nowFn, err := opts.validateCommon()
	if err != nil {
		return err
	}

	ext := opts.Ext
	if ext == "" {
		ext = ".pem"
	}
	normExt, err := safefs.NormalizeExt(ext)
	if err != nil {
		return err
	}

	opts.Now = fixedClock(nowFn().UTC())

	workers := opts.Workers
	if workers <= 0 {
		workers = safefs.DefaultWorkers()
	}

	// Fan in reports from concurrent workers to a single collector goroutine so callers' emit
	// callbacks execute sequentially with zero external synchronization.
	results := make(chan Report, workers*2)
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		for r := range results {
			emit(r)
		}
	}()

	walkErr := safefs.WalkDir(ctx, dir, normExt, maxSize, workers, opts.FollowSymlinks, func(entry safefs.Entry) {
		if entry.Err != nil {
			results <- Report{
				Target: entry.Path,
				Status: StatusInvalid,
				Error:  formatPathError(entry.Path, entry.Err),
			}
			return
		}
		defer clear(entry.Data)

		certs, parseErr := ParseCertificates(entry.Data, entry.Ext)
		if parseErr != nil {
			results <- Report{
				Target: entry.Path,
				Status: StatusInvalid,
				Error:  formatPathError(entry.Path, parseErr),
			}
			return
		}

		for _, r := range EvaluateCertificates(entry.Path, certs, opts) {
			results <- r
		}
	})

	close(results)
	<-collectorDone
	return walkErr
}

// CheckDir recursively checks all matching certificate files under dir and returns their reports.
func CheckDir(ctx context.Context, dir string, opts Options) ([]Report, error) {
	var reports []Report
	err := StreamDir(ctx, dir, opts, func(r Report) {
		reports = append(reports, r)
	})
	return reports, err
}

// fixedClock freezes the evaluation timestamp across a single scan batch.
func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

// formatPathError strips duplicate file/target paths already displayed in Report.Target.
func formatPathError(target string, err error) string {
	msg := err.Error()
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Path != "" {
		msg = strings.ReplaceAll(msg, pathErr.Path+": ", "")
	}
	if target != "" {
		msg = strings.ReplaceAll(msg, target+": ", "")
	}
	return msg
}
