// remote.go orchestrates concurrent lightweight TLS peer-certificate inspection and
// trust-anchor loading for remote endpoints without overlapping tlstester's protocol sweeps.
//
// OBJECTIVES:
// Provide high-volume remote endpoint expiration and basic chain verification while still
// capturing validity metadata for expired, self-signed, or hostname-mismatched certificates.
//
// CORE COMPONENTS & DATA FLOW:
//   - LoadRootCAs / ReadTargetsFile: Safely read CA bundles and target lists via internal/safefs.
//   - StreamTargets / CheckTargets: Bounded worker pool -> FetchPeerCertificates -> EvaluateCertificates
//     -> optional post-handshake VerifyLeafChain -> single collector goroutine.
package checkcert

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/edsilegxrepo/checkcert/internal/remote"
	"github.com/edsilegxrepo/checkcert/internal/safefs"
)

// --- 1. Trust Anchor & Target List Loaders ---

// LoadRootCAs loads PEM/DER trust anchor certificates from caFile into a CertPool.
func LoadRootCAs(caFile string, followSymlinks bool) (*x509.CertPool, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(caFile))
	data, err := safefs.ReadRegularFile(cleanPath, safefs.DefaultMaxFileSize, followSymlinks)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	defer clear(data)

	certs, err := ParseCertificates(data, filepath.Ext(cleanPath))
	if err != nil {
		return nil, fmt.Errorf("parse CA file: %w", err)
	}

	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

// ReadTargetsFile reads a line-delimited list of remote targets safely with size and file-type bounds.
func ReadTargetsFile(path string, maxBytes int64, followSymlinks bool) ([]string, error) {
	if maxBytes <= 0 {
		maxBytes = safefs.DefaultMaxFileSize
	}
	data, err := safefs.ReadRegularFile(path, maxBytes, followSymlinks)
	if err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	defer clear(data)

	targets, err := remote.ParseTargetsList(data)
	if err != nil {
		return nil, fmt.Errorf("parse targets file: %w", err)
	}
	return targets, nil
}

// StreamTargets inspects remote TLS endpoints concurrently using a bounded worker pool and invokes
// emit sequentially from a collector goroutine for each certificate report.
//
// --- 2. Concurrent Remote Inspection Pipeline ---
func StreamTargets(ctx context.Context, targets []string, opts Options, emit func(Report)) error {
	if emit == nil {
		return errors.New("emit callback cannot be nil")
	}

	_, nowFn, err := opts.validateCommon()
	if err != nil {
		return err
	}

	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return fmt.Errorf("timeout must be positive, got %s", timeout)
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = safefs.DefaultWorkers()
	}

	fixedNow := nowFn().UTC()
	evalOpts := opts
	evalOpts.Now = fixedClock(fixedNow)

	jobs := make(chan string, workers*2)
	results := make(chan Report, workers*2)

	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		for r := range results {
			emit(r)
		}
	}()

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for raw := range jobs {
				if ctx.Err() != nil {
					continue
				}
				for _, r := range inspectRemoteTarget(ctx, raw, timeout, fixedNow, evalOpts) {
					results <- r
				}
			}
		}()
	}

	var sendErr error
sendLoop:
	for _, target := range targets {
		select {
		case jobs <- target:
		case <-ctx.Done():
			sendErr = ctx.Err()
			break sendLoop
		}
	}

	close(jobs)
	wg.Wait()
	close(results)
	<-collectorDone

	if sendErr != nil {
		return sendErr
	}
	return ctx.Err()
}

// CheckTargets inspects all remote TLS targets concurrently and returns their reports.
func CheckTargets(ctx context.Context, targets []string, opts Options) ([]Report, error) {
	var reports []Report
	err := StreamTargets(ctx, targets, opts, func(r Report) {
		reports = append(reports, r)
	})
	return reports, err
}

// inspectRemoteTarget dials a single normalized host:port, evaluates all presented certificates,
// and optionally checks leaf chain trust while preserving expiration dates on untrusted certs.
func inspectRemoteTarget(ctx context.Context, raw string, timeout time.Duration, now time.Time, opts Options) []Report {
	addr, host, err := remote.ParseTarget(raw)
	if err != nil {
		return []Report{{
			Target: strings.TrimSpace(raw),
			Status: StatusInvalid,
			Error:  err.Error(),
		}}
	}

	certs, fetchErr := remote.FetchPeerCertificates(ctx, addr, host, opts.ServerName, timeout)
	if fetchErr != nil {
		return []Report{{
			Target: addr,
			Status: StatusInvalid,
			Error:  formatPathError(addr, fetchErr),
		}}
	}

	reports := EvaluateCertificates(addr, certs, opts)
	if !opts.InsecureSkipVerify && len(reports) > 0 {
		leafStatus := reports[0].Status
		if leafStatus == StatusValid || leafStatus == StatusExpiring {
			verifyHost := strings.TrimSpace(opts.ServerName)
			if verifyHost == "" {
				verifyHost = host
			}
			if verifyErr := remote.VerifyLeafChain(certs, verifyHost, opts.RootCAs, now); verifyErr != nil {
				reports[0].Status = StatusUntrusted
				reports[0].Error = verifyErr.Error()
			}
		}
	}
	return reports
}
