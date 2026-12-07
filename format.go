// format.go implements sanitized report sorting and serialization across table, CSV,
// JSON, and streaming NDJSON formats.
//
// OBJECTIVES:
// Guarantee deterministic output ordering for buffered formats, O(1) memory streaming for
// NDJSON scans, and terminal/CSV injection protection across all untrusted fields.
//
// CORE COMPONENTS & DATA FLOW:
//   - WriteReport: Clones/sorts reports and dispatches to report.WriteTable, WriteCSV, or JSON encoders.
//   - NewNDJSONStreamWriter: Emits sanitized single-line JSON records directly to an io.Writer.
//   - SortReports: Sorts reports deterministically by name, remaining days, or status severity.
package checkcert

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	"github.com/edsilegxrepo/checkcert/internal/report"
)

// --- 1. Report Writers & Sanitizers ---

// WriteReport serializes reports to w using the requested FormatOptions.
// For table, json, and csv formats, reports default to SortName when Sort is SortNone.
func WriteReport(w io.Writer, reports []Report, opts FormatOptions) error {
	if w == nil {
		return fmt.Errorf("output writer cannot be nil")
	}

	format := opts.Format
	if format == "" {
		format = FormatTable
	}

	sortBy := opts.Sort
	if sortBy == SortNone && format != FormatNDJSON {
		sortBy = SortName
	}

	ordered := slices.Clone(reports)
	if sortBy != SortNone {
		if err := SortReports(ordered, sortBy); err != nil {
			return err
		}
	}

	switch format {
	case FormatTable:
		return report.WriteTable(w, toRows(ordered), opts.ShowHeader)
	case FormatCSV:
		return report.WriteCSV(w, toRows(ordered), opts.ShowHeader)
	case FormatJSON:
		sanitized := sanitizeReports(ordered)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(sanitized)
	case FormatNDJSON:
		enc := json.NewEncoder(w)
		for _, r := range ordered {
			if err := enc.Encode(sanitizeReport(r)); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported report format %q", format)
	}
}

// NewNDJSONStreamWriter returns a single-record NDJSON streaming emitter writing directly to w.
func NewNDJSONStreamWriter(w io.Writer) (func(Report) error, error) {
	if w == nil {
		return nil, fmt.Errorf("output writer cannot be nil")
	}
	enc := json.NewEncoder(w)
	return func(r Report) error {
		return enc.Encode(sanitizeReport(r))
	}, nil
}

// sanitizeReport strips ANSI, C0/C1, and BiDi sequences from untrusted fields for JSON/NDJSON output.
func sanitizeReport(r Report) Report {
	r.Target = report.SanitizeDisplay(r.Target)
	r.CommonName = report.SanitizeDisplay(r.CommonName)
	r.Issuer = report.SanitizeDisplay(r.Issuer)
	r.Error = report.SanitizeDisplay(r.Error)
	if len(r.SANs) > 0 {
		cleanSANs := make([]string, len(r.SANs))
		for i, san := range r.SANs {
			cleanSANs[i] = report.SanitizeDisplay(san)
		}
		r.SANs = cleanSANs
	}
	return r
}

// sanitizeReports returns a sanitized copy of reports, guaranteeing a non-nil slice for JSON [].
func sanitizeReports(reports []Report) []Report {
	if len(reports) == 0 {
		return []Report{}
	}
	out := make([]Report, len(reports))
	for i, r := range reports {
		out[i] = sanitizeReport(r)
	}
	return out
}

// --- 2. Deterministic Sorting & Row Projection ---

// SortReports sorts reports in place according to sortBy.
func SortReports(reports []Report, sortBy SortBy) error {
	switch sortBy {
	case SortNone:
		return nil
	case SortName:
		slices.SortFunc(reports, compareByName)
		return nil
	case SortDays:
		slices.SortFunc(reports, compareByDays)
		return nil
	case SortStatus:
		slices.SortFunc(reports, compareByStatus)
		return nil
	default:
		return fmt.Errorf("unsupported sort order %q", sortBy)
	}
}

func compareByName(a, b Report) int {
	if c := cmp.Compare(a.Target, b.Target); c != 0 {
		return c
	}
	return cmp.Compare(a.BundleIndex, b.BundleIndex)
}

func compareByDays(a, b Report) int {
	if a.HasDates != b.HasDates {
		if a.HasDates {
			return -1
		}
		return 1
	}
	if a.HasDates {
		if c := cmp.Compare(a.DaysToExpire, b.DaysToExpire); c != 0 {
			return c
		}
	}
	return compareByName(a, b)
}

func compareByStatus(a, b Report) int {
	if c := cmp.Compare(statusRank(a.Status), statusRank(b.Status)); c != 0 {
		return c
	}
	return compareByDays(a, b)
}

func statusRank(s Status) int {
	switch s {
	case StatusExpired:
		return 0
	case StatusNotYetValid:
		return 1
	case StatusInvalid:
		return 2
	case StatusUntrusted:
		return 3
	case StatusExpiring:
		return 4
	case StatusValid:
		return 5
	default:
		return 6
	}
}

func toRows(reports []Report) []report.Row {
	rows := make([]report.Row, 0, len(reports))
	for _, r := range reports {
		target := r.Target
		if r.BundleTotal > 1 && r.BundleIndex > 0 {
			target = fmt.Sprintf("%s [%d/%d]", r.Target, r.BundleIndex, r.BundleTotal)
		}

		exp := ""
		if r.HasDates && !r.Expiration.IsZero() {
			exp = r.Expiration.UTC().Format("2006-01-02")
		}

		rows = append(rows, report.Row{
			Target:       target,
			CommonName:   r.CommonName,
			Issuer:       r.Issuer,
			Status:       string(r.Status),
			Expiration:   exp,
			DaysToExpire: r.DaysToExpire,
			HasDates:     r.HasDates,
			Error:        r.Error,
		})
	}
	return rows
}
