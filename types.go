// Package checkcert provides high-volume, concurrency-safe X.509 certificate
// expiration and validity auditing for local files, directory trees, and certificate bundles.
package checkcert

import (
	"time"

	"github.com/edsilegxrepo/checkcert/internal/safefs"
)

// MaxExpiringDays caps the renewal threshold to prevent int64 time.Duration overflow.
const MaxExpiringDays = 36500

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
	FormatTable  Format = "table"
	FormatJSON   Format = "json"
	FormatNDJSON Format = "ndjson"
	FormatCSV    Format = "csv"
)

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

// Options configures certificate discovery and evaluation.
type Options struct {
	// ExpiringDays flags certificates expiring within this many days (0..36500).
	ExpiringDays int
	// Ext filters directory scans by file extension (default ".pem").
	Ext string
	// MaxFileSize caps bytes read per file (default 10 MiB).
	MaxFileSize int64
	// FollowSymlinks enables following intra-root symlinks during scans.
	FollowSymlinks bool
	// Now supplies the evaluation clock; defaults to time.Now().UTC().
	Now func() time.Time
}

// DefaultOptions returns safe production defaults for certificate auditing.
func DefaultOptions() Options {
	return Options{
		ExpiringDays: 30,
		Ext:          ".pem",
		MaxFileSize:  safefs.DefaultMaxFileSize,
	}
}

// FormatOptions configures report rendering.
type FormatOptions struct {
	Format     Format
	ShowHeader bool
}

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

// Summarize computes status counts across reports.
func Summarize(reports []Report) Summary {
	s := Summary{Total: len(reports)}
	for _, r := range reports {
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
	return s
}
