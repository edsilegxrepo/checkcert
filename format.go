package checkcert

import (
	"fmt"
	"io"

	"github.com/edsilegxrepo/checkcert/internal/report"
)

// WriteReport serializes reports to w using the requested FormatOptions.
func WriteReport(w io.Writer, reports []Report, opts FormatOptions) error {
	if w == nil {
		return fmt.Errorf("output writer cannot be nil")
	}

	format := opts.Format
	if format == "" {
		format = FormatTable
	}

	switch format {
	case FormatTable:
		return report.WriteTable(w, toRows(reports), opts.ShowHeader)
	default:
		return fmt.Errorf("unsupported report format %q", format)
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
