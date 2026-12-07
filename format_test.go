package checkcert

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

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
}
