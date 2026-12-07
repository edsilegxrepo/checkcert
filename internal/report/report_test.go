package report

import (
	"bytes"
	"strings"
	"testing"
)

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
