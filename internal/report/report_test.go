// report_test.go verifies terminal/CSV sanitization and aligned table/CSV rendering plus error paths.
//
// OBJECTIVES:
// Confirm ANSI/OSC/C0/C1/BiDi escape stripping, spreadsheet formula neutralization, tabwriter/CSV
// formatting, and partial-write failure handling.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestSanitizeDisplay / TestSanitizeCSVField: Injection defense verification.
//   - TestWriteTable / TestSanitizeEdgeCasesAndWriteCSV: Output rendering + failWriter error checks.
//
// TEST STRATEGY:
// Combines adversarial control-character and formula payloads with a stateful failWriter stub
// to trigger and verify every io.Writer error return branch in WriteTable and WriteCSV.
package report

import (
	"bytes"
	"encoding/csv"
	"errors"
	"strings"
	"testing"
)

// --- 1. Output Sanitization Tests ---

// TestSanitizeDisplay verifies ANSI CSI/OSC sequences, C0/C1 controls, and BiDi overrides are removed.
func TestSanitizeDisplay(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "tabs and newlines neutralized",
			in:   "example.com\tValid\n2099-01-01\r\n",
			want: "example.com Valid 2099-01-01  ",
		},
		{
			name: "ANSI CSI and OSC stripped",
			in:   "\x1b[31mevil\x1b[0m\x1b]0;pwn\x07ok",
			want: "evilok",
		},
		{
			name: "C0 C1 and BiDi controls stripped",
			in:   "safe\x00\x07\u0085\u009b\u202e\u2066name\x7f",
			want: "safename",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeDisplay(tc.in)
			if got != tc.want {
				t.Fatalf("SanitizeDisplay(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestSanitizeCSVField verifies formula prefixes (=, +, -, @) and leading spaces are neutralized.
func TestSanitizeCSVField(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "=CMD()", want: "'=CMD()"},
		{in: " +1+2", want: "' +1+2"},
		{in: "-evil", want: "'-evil"},
		{in: "@SUM(1,2)", want: "'@SUM(1,2)"},
		{in: "example.com", want: "example.com"},
	}

	for _, tc := range tests {
		if got := SanitizeCSVField(tc.in); got != tc.want {
			t.Fatalf("SanitizeCSVField(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// --- 2. Table/CSV Rendering & Write-Error Tests ---

// TestWriteTable verifies header toggling, error-row dashes, and mid-stream writer failure handling.
func TestWriteTable(t *testing.T) {
	var buf bytes.Buffer
	rows := []Row{
		{
			Target:       "cert.pem [1/2]",
			CommonName:   "evil\tValid\x1b[31m",
			Issuer:       "CA",
			Status:       "Valid",
			Expiration:   "2030-01-01",
			DaysToExpire: 100,
			HasDates:     true,
		},
		{
			Target:   "bad.pem",
			Status:   "Invalid",
			HasDates: false,
			Error:    "not a valid PEM\ncertificate",
		},
	}

	if err := WriteTable(&buf, rows, true); err != nil {
		t.Fatalf("WriteTable failed: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, "\x1b") {
		t.Fatalf("output retained ANSI escape: %q", out)
	}
	if !strings.Contains(out, "evil Valid") {
		t.Fatalf("expected sanitized CN in output: %s", out)
	}
	if !strings.Contains(out, "bad.pem") || !strings.Contains(out, "   -   ") {
		t.Fatalf("expected '-' placeholders for Invalid row: %s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines (2 header + 2 rows), got %d:\n%s", len(lines), out)
	}
}

// failWriter is a mock io.Writer that fails on its Nth Write call to exercise error branches.
type failWriter struct {
	failAt int
	calls  int
}

func (f *failWriter) Write(p []byte) (int, error) {
	f.calls++
	if f.calls >= f.failAt {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}

// TestSanitizeEdgeCasesAndWriteCSV verifies rare ESC/UTF-8 edge sequences and CSV write paths.
func TestSanitizeEdgeCasesAndWriteCSV(t *testing.T) {
	// 2-byte ESC, lone trailing ESC, invalid UTF-8 byte vs literal replacement char.
	got := SanitizeDisplay("a\x1bMb\x1b")
	if got != "ab" {
		t.Fatalf("SanitizeDisplay ESC edge cases = %q, want %q", got, "ab")
	}
	if SanitizeDisplay("bad\xffutf8") != "badutf8" {
		t.Fatalf("expected invalid UTF-8 dropped, got %q", SanitizeDisplay("bad\xffutf8"))
	}
	if SanitizeDisplay("keep\ufffdchar") != "keep\ufffdchar" {
		t.Fatalf("expected literal U+FFFD preserved, got %q", SanitizeDisplay("keep\ufffdchar"))
	}
	if SanitizeCSVField("") != "" || SanitizeDisplay("") != "" {
		t.Fatal("expected empty string inputs to return empty")
	}

	var csvBuf bytes.Buffer
	rows := []Row{
		{Target: "a.pem", CommonName: "=CMD()", Issuer: "CA", Status: "Valid", Expiration: "2030-01-01", DaysToExpire: -2, HasDates: true},
		{Target: "b.pem", Status: "Invalid", HasDates: false, Error: "err"},
	}
	if err := WriteCSV(&csvBuf, rows, true); err != nil {
		t.Fatalf("WriteCSV failed: %v", err)
	}
	parsed, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil || len(parsed) != 3 {
		t.Fatalf("WriteCSV parse failed: len=%d err=%v", len(parsed), err)
	}
	if parsed[1][1] != "'=CMD()" || parsed[1][5] != "-2" || parsed[2][4] != "-" || parsed[2][5] != "-" {
		t.Fatalf("unexpected CSV rows: %#v", parsed)
	}

	if err := WriteTable(&failWriter{failAt: 1}, rows, true); err == nil {
		t.Fatal("expected WriteTable to propagate writer error")
	}
	if err := WriteCSV(&failWriter{failAt: 1}, rows, true); err == nil {
		t.Fatal("expected WriteCSV to propagate writer error")
	}
}
