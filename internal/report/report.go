// Package report provides output sanitization and formatted report rendering.
//
// OBJECTIVES:
// Prevent terminal escape, column, BiDi, and CSV formula injection from untrusted certificate
// fields while rendering aligned table and RFC 4180 CSV outputs.
//
// CORE COMPONENTS & DATA FLOW:
//   - SanitizeDisplay / SanitizeCSVField: Strip ANSI/C0/C1/BiDi controls and escape formula prefixes.
//   - WriteTable / WriteCSV: Render sanitized Row slices to an injected io.Writer.
package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode/utf8"
)

// --- 1. Report Row Model & Input Sanitization ---

// Row represents a pre-formatted, format-agnostic report row for rendering.
type Row struct {
	Target       string
	CommonName   string
	Issuer       string
	Status       string
	Expiration   string
	DaysToExpire int
	HasDates     bool
	Error        string
}

// SanitizeDisplay strips ANSI escape sequences, ASCII/C1 control characters, and Unicode
// BiDi formatting overrides, and normalizes tabs/newlines to spaces to prevent terminal
// and table-column injection.
func SanitizeDisplay(s string) string {
	if s == "" {
		return ""
	}

	stripped := stripANSI(s)
	var b strings.Builder
	b.Grow(len(stripped))

	for i := 0; i < len(stripped); {
		r, size := utf8.DecodeRuneInString(stripped[i:])
		i += size
		switch {
		case r == '\t' || r == '\r' || r == '\n':
			b.WriteByte(' ')
		case r <= 0x1F || r == 0x7F:
			continue
		case r >= 0x0080 && r <= 0x009F:
			continue
		case isBiDiControl(r):
			continue
		// Drop invalid UTF-8 bytes (decoded as 1-byte RuneError) while keeping literal 3-byte U+FFFD.
		case r == utf8.RuneError && size == 1:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SanitizeCSVField sanitizes a string for display and neutralizes spreadsheet formula
// prefixes (=, +, -, @) to mitigate CSV formula injection.
func SanitizeCSVField(s string) string {
	clean := SanitizeDisplay(s)
	if clean == "" {
		return ""
	}
	trimmed := strings.TrimLeft(clean, " ")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + clean
		}
	}
	return clean
}

// isBiDiControl reports whether r is a Unicode bidirectional override/isolate rune.
func isBiDiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x061C
}

// stripANSI removes common ESC-initiated ANSI sequences (CSI, OSC, DCS/PM/APC, 2-byte ESC).
func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] != '\x1b' {
			b.WriteByte(s[i])
			i++
			continue
		}

		// Lone trailing ESC.
		if i+1 >= len(s) {
			i++
			continue
		}

		next := s[i+1]
		switch next {
		case '[': // CSI: ESC [ params intermediate final (0x40..0x7E)
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7E) {
				j++
			}
			if j < len(s) {
				j++
			}
			i = j
		case ']', 'P', 'X', '^', '_': // String-terminated sequences: BEL or ESC \
			j := i + 2
			for j < len(s) {
				if s[j] == '\x07' {
					j++
					break
				}
				if s[j] == '\x1b' && j+1 < len(s) && s[j+1] == '\\' {
					j += 2
					break
				}
				j++
			}
			i = j
		default: // 2-byte ESC sequence
			i += 2
		}
	}
	return b.String()
}

// WriteTable writes sanitized rows as an aligned tab-separated table to w.
//
// --- 2. Table & CSV Renderers ---
func WriteTable(w io.Writer, rows []Row, showHeader bool) error {
	tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)

	if showHeader {
		if _, err := fmt.Fprintln(tw, "Object Name (Target)\tCommon Name / SAN\tIssuer\tStatus\tExpiration\tDays\tError"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(tw, "--------------------\t-----------------\t------\t------\t----------\t----\t-----"); err != nil {
			return err
		}
	}

	for _, r := range rows {
		exp := "-"
		days := "-"
		if r.HasDates {
			exp = r.Expiration
			days = strconv.Itoa(r.DaysToExpire)
		}

		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			SanitizeDisplay(r.Target),
			SanitizeDisplay(r.CommonName),
			SanitizeDisplay(r.Issuer),
			SanitizeDisplay(r.Status),
			SanitizeDisplay(exp),
			days,
			SanitizeDisplay(r.Error),
		); err != nil {
			return err
		}
	}

	return tw.Flush()
}

// WriteCSV writes sanitized rows in RFC 4180 CSV format with formula-injection protection.
func WriteCSV(w io.Writer, rows []Row, showHeader bool) error {
	cw := csv.NewWriter(w)

	if showHeader {
		if err := cw.Write([]string{"Target", "CommonName", "Issuer", "Status", "Expiration", "Days", "Error"}); err != nil {
			return err
		}
	}

	for _, r := range rows {
		exp := "-"
		days := "-"
		if r.HasDates {
			exp = r.Expiration
			days = strconv.Itoa(r.DaysToExpire)
		}

		record := []string{
			SanitizeCSVField(r.Target),
			SanitizeCSVField(r.CommonName),
			SanitizeCSVField(r.Issuer),
			SanitizeCSVField(r.Status),
			SanitizeDisplay(exp),
			days,
			SanitizeCSVField(r.Error),
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}

	cw.Flush()
	return cw.Error()
}
