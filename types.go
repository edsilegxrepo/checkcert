// Package checkcert provides high-volume, concurrency-safe X.509 certificate
// expiration and validity auditing for local files, directory trees, certificate bundles,
// and lightweight remote TLS endpoints.
//
// OBJECTIVES:
// Provide a zero-dependency, library-first auditing core optimized for high throughput,
// bounded memory, safe filesystem confinement, and deterministic alerting status outputs.
//
// CORE COMPONENTS & DATA FLOW:
//   - types.go: Core data models (Status, Format, SortBy, Report, Options, Summary).
//   - cert.go: Multi-block PEM/DER parsing, atomic UTC expiration math, local file/dir runners.
//   - remote.go: Concurrent remote TLS peer-certificate retrieval and post-handshake verification.
//   - format.go: Sanitized sorting and serialization (table, json, ndjson, csv).
package checkcert

import (
	"crypto/x509"
	"time"

	"github.com/edsilegxrepo/checkcert/internal/safefs"
)

// --- 1. Thresholds, Defaults & Enumerations ---

// MaxExpiringDays caps the renewal threshold to prevent int64 time.Duration overflow.
const MaxExpiringDays = 36500

// DefaultTimeout is the default dial and TLS handshake timeout for remote target checks.
const DefaultTimeout = 10 * time.Second

// DefaultWorkers returns the default bounded worker count derived from GOMAXPROCS.
func DefaultWorkers() int {
	return safefs.DefaultWorkers()
}

// Status represents the evaluated validity state of a certificate or target.
type Status string

const (
	// StatusValid indicates the certificate is currently valid and outside the renewal threshold.
	StatusValid Status = "Valid"
	// StatusExpiring indicates the certificate is valid but expires within the configured threshold.
	StatusExpiring Status = "Expiring"
	// StatusExpired indicates the certificate's NotAfter timestamp has passed.
	StatusExpired Status = "Expired"
	// StatusNotYetValid indicates the certificate's NotBefore timestamp is in the future.
	StatusNotYetValid Status = "NotYetValid"
	// StatusUntrusted indicates a certificate failed chain or hostname verification.
	StatusUntrusted Status = "Untrusted"
	// StatusInvalid indicates the target could not be read, decoded, or parsed.
	StatusInvalid Status = "Invalid"
)

// Format specifies the report serialization format.
type Format string

const (
	// FormatTable renders a human-readable, tab-aligned ASCII table.
	FormatTable Format = "table"
	// FormatJSON renders a pretty-printed JSON array ([] when empty).
	FormatJSON Format = "json"
	// FormatNDJSON renders newline-delimited JSON records suitable for O(1) streaming.
	FormatNDJSON Format = "ndjson"
	// FormatCSV renders RFC 4180 CSV with spreadsheet formula neutralization.
	FormatCSV Format = "csv"
)

// SortBy defines deterministic report ordering strategies.
type SortBy string

const (
	// SortNone preserves arrival order (used for unbuffered NDJSON streaming).
	SortNone SortBy = ""
	// SortName orders reports lexicographically by Target and BundleIndex.
	SortName SortBy = "name"
	// SortDays orders dated reports ascending by DaysToExpire, placing undated rows last.
	SortDays SortBy = "days"
	// SortStatus orders reports by severity rank (Expired -> Valid), then by DaysToExpire.
	SortStatus SortBy = "status"
)

// --- 2. Core Data Models & Options ---

// Report contains the evaluation result for a single certificate or failed target.
type Report struct {
	Target       string    `json:"target"`
	BundleIndex  int       `json:"bundle_index,omitempty"`
	BundleTotal  int       `json:"bundle_total,omitempty"`
	CommonName   string    `json:"common_name"`
	SANs         []string  `json:"sans,omitempty"`
	Issuer       string    `json:"issuer"`
	Status       Status    `json:"status"`
	NotBefore    time.Time `json:"not_before,omitempty"`
	Expiration   time.Time `json:"expiration,omitempty"`
	DaysToExpire int       `json:"days_to_expire"`
	HasDates     bool      `json:"has_dates"`
	Error        string    `json:"error,omitempty"`
}

// Options configures certificate discovery, remote fetching, and evaluation.
type Options struct {
	// ExpiringDays flags certificates expiring within this many days (0..36500).
	ExpiringDays int
	// Ext filters directory scans by file extension (default ".pem").
	Ext string
	// MaxFileSize caps bytes read per file (default 10 MiB).
	MaxFileSize int64
	// Workers bounds concurrent file/target inspection goroutines (default GOMAXPROCS-derived).
	Workers int
	// FollowSymlinks enables following intra-root symlinks during scans.
	FollowSymlinks bool
	// Timeout bounds dial and TLS handshake duration for remote target checks (default 10s).
	Timeout time.Duration
	// ServerName overrides TLS SNI and hostname verification for remote target checks.
	ServerName string
	// InsecureSkipVerify skips chain and hostname verification for remote targets while still reporting validity dates.
	InsecureSkipVerify bool
	// RootCAs provides custom trust anchors for remote chain verification (defaults to system roots when nil).
	RootCAs *x509.CertPool
	// Now supplies the evaluation clock; defaults to time.Now().UTC().
	Now func() time.Time
}

// DefaultOptions returns safe production defaults for certificate auditing.
func DefaultOptions() Options {
	return Options{
		ExpiringDays: 30,
		Ext:          ".pem",
		MaxFileSize:  safefs.DefaultMaxFileSize,
		Workers:      safefs.DefaultWorkers(),
		Timeout:      DefaultTimeout,
	}
}

// FormatOptions configures report rendering and sorting.
type FormatOptions struct {
	Format     Format
	ShowHeader bool
	Sort       SortBy
}

// --- 3. Aggregation & Summary Helpers ---

// Summary aggregates report counts by status.
type Summary struct {
	Total       int
	Valid       int
	Expiring    int
	Expired     int
	NotYetValid int
	Untrusted   int
	Invalid     int
}

// Add increments summary counters for a single Report.
func (s *Summary) Add(r Report) {
	s.Total++
	switch r.Status {
	case StatusValid:
		s.Valid++
	case StatusExpiring:
		s.Expiring++
	case StatusExpired:
		s.Expired++
	case StatusNotYetValid:
		s.NotYetValid++
	case StatusUntrusted:
		s.Untrusted++
	case StatusInvalid:
		s.Invalid++
	}
}

// Summarize computes status counts across reports.
func Summarize(reports []Report) Summary {
	var s Summary
	for _, r := range reports {
		s.Add(r)
	}
	return s
}
