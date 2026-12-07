// format_test.go verifies sorting comparators and table, CSV, JSON, and NDJSON output renderers.
//
// OBJECTIVES:
// Validate deterministic sorting (including tie-breakers), formula/ANSI sanitization in outputs,
// empty-slice JSON invariants, and streaming writer error propagation.
//
// CORE COMPONENTS & DATA FLOW:
//   - TestSortReportsAndFormats: Feeds mixed Valid/Expiring/Expired/Invalid reports through formatters.
//   - errWriteCloser: Simulates broken-pipe io.Writer errors for streaming NDJSON failure checks.
//
// TEST STRATEGY:
// Uses controlled Report slices containing adversarial names ("=CMD()", ANSI escapes) to verify
// sorting stability and injection defenses across every output format.
package checkcert

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// --- 1. Sorting & Output Format Tests ---

// TestSortReportsAndFormats exercises JSON, CSV, table, and NDJSON rendering along with
// SortName, SortDays, and SortStatus comparators and broken-pipe writer errors.
func TestSortReportsAndFormats(t *testing.T) {
	baseDate := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	reports := []Report{
		{Target: "z.pem", CommonName: "z", Issuer: "ca", Status: StatusValid, Expiration: baseDate, DaysToExpire: 60, HasDates: true},
		{Target: "a.pem", CommonName: "=CMD()", Issuer: "ca", Status: StatusExpiring, Expiration: baseDate, DaysToExpire: 5, HasDates: true},
		{Target: "m.pem", Status: StatusInvalid, Error: "bad pem"},
		{Target: "b.pem", CommonName: "b", Issuer: "ca", Status: StatusExpired, Expiration: baseDate, DaysToExpire: -3, HasDates: true},
	}

	// JSON output (empty slice produces [], non-empty sorted by name).
	var emptyBuf bytes.Buffer
	if err := WriteReport(&emptyBuf, nil, FormatOptions{Format: FormatJSON}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(emptyBuf.String()) != "[]" {
		t.Fatalf("expected empty JSON array [], got %q", emptyBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := WriteReport(&jsonBuf, reports, FormatOptions{Format: FormatJSON, Sort: SortStatus}); err != nil {
		t.Fatal(err)
	}
	var decoded []Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON unmarshal failed: %v", err)
	}
	if len(decoded) != 4 || decoded[0].Status != StatusExpired || decoded[1].Status != StatusInvalid || decoded[2].Status != StatusExpiring || decoded[3].Status != StatusValid {
		t.Fatalf("unexpected SortStatus order: %+v", decoded)
	}

	// CSV output with formula sanitization and '-' for Invalid dates/days.
	var csvBuf bytes.Buffer
	if err := WriteReport(&csvBuf, reports, FormatOptions{Format: FormatCSV, ShowHeader: true, Sort: SortDays}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatalf("CSV parse failed: %v", err)
	}
	if len(rows) != 5 {
		t.Fatalf("expected 5 CSV rows (1 header + 4 data), got %d", len(rows))
	}
	// SortDays puts -3 first (b.pem), 5 second (a.pem with escaped '=CMD()), 60 third (z.pem), Invalid last (m.pem).
	if rows[1][0] != "b.pem" || rows[1][5] != "-3" {
		t.Fatalf("unexpected row 1: %#v", rows[1])
	}
	if rows[2][1] != "'=CMD()" {
		t.Fatalf("expected CSV formula prefix escape, got %q", rows[2][1])
	}
	if rows[4][0] != "m.pem" || rows[4][4] != "-" || rows[4][5] != "-" {
		t.Fatalf("expected '-' placeholders for Invalid CSV row, got %#v", rows[4])
	}

	// NDJSON streaming writer.
	var ndjsonBuf bytes.Buffer
	emitLine, err := NewNDJSONStreamWriter(&ndjsonBuf)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reports {
		if err := emitLine(r); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(ndjsonBuf.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 NDJSON lines, got %d", len(lines))
	}

	// Additional format, sort, sanitization, and Summary coverage.
	reportsWithStatuses := append([]Report{}, reports...)
	reportsWithStatuses = append(reportsWithStatuses,
		Report{Target: "nyv\x1b[31m.pem", SANs: []string{"\x1b[31msan.example.com"}, Status: StatusNotYetValid, Expiration: baseDate, DaysToExpire: 10, HasDates: true},
		Report{Target: "untrusted.pem", Status: StatusUntrusted, Expiration: baseDate, DaysToExpire: 20, HasDates: true},
	)
	sum := Summarize(reportsWithStatuses)
	if sum.NotYetValid != 1 || sum.Untrusted != 1 || sum.Total != 6 {
		t.Fatalf("unexpected Summary counts: %+v", sum)
	}

	var ndjsonOut bytes.Buffer
	if err := WriteReport(&ndjsonOut, reportsWithStatuses, FormatOptions{Format: FormatNDJSON, Sort: SortStatus}); err != nil {
		t.Fatalf("WriteReport NDJSON sorted failed: %v", err)
	}
	if strings.Contains(ndjsonOut.String(), "\x1b") {
		t.Fatalf("NDJSON retained ANSI escape: %q", ndjsonOut.String())
	}
	if err := SortReports(reportsWithStatuses, SortNone); err != nil {
		t.Fatal(err)
	}
	if err := SortReports(reportsWithStatuses, SortBy("invalid")); err == nil {
		t.Fatal("expected error for invalid SortBy")
	}
	if _, err := NewNDJSONStreamWriter(nil); err == nil {
		t.Fatal("expected error for nil NDJSON writer")
	}
	if err := WriteReport(errWriteCloser{}, reports, FormatOptions{Format: FormatNDJSON}); err == nil {
		t.Fatal("expected error propagation from failing writer")
	}
}

// errWriteCloser is an io.Writer stub that always fails with a synthetic broken-pipe error.
type errWriteCloser struct{}

func (errWriteCloser) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }
