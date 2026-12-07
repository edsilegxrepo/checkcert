// Package cli handles command-line flag parsing, validation, version resolution,
// and diagnostic exit-code calculation for the checkcert binary.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"strings"

	"github.com/edsilegxrepo/checkcert"
	"github.com/edsilegxrepo/checkcert/internal/safefs"
)

// Granular diagnostic exit codes.
const (
	ExitOK         = 0
	ExitUsageError = 1
	ExitExpiring   = 2
	ExitExpired    = 3
	ExitError      = 4
	ExitNoCerts    = 5
	ExitCancelled  = 130
)

// Config holds parsed and validated CLI options.
type Config struct {
	Dir            string
	File           string
	Ext            string
	Days           int
	MaxFileSize    int64
	FollowSymlinks bool
	ShowHeader     bool
	IgnoreEmpty    bool
	Strict         bool
	ShowVersion    bool
}

// ParseArgs parses command-line arguments using a local FlagSet and validates Config.
// When handled is true, the caller should exit immediately with exitCode without running checks.
func ParseArgs(args []string, stderr io.Writer) (cfg Config, exitCode int, handled bool) {
	fs := flag.NewFlagSet("checkcert", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&cfg.Dir, "dir", "", "Directory containing certificate files to scan recursively")
	fs.StringVar(&cfg.File, "file", "", "Single certificate file to check")
	fs.StringVar(&cfg.Ext, "ext", ".pem", "File extension filter for directory scans (e.g., .pem, .crt)")
	fs.IntVar(&cfg.Days, "days", 30, "Warn when certificate expires within this many days (0..36500)")
	fs.Int64Var(&cfg.MaxFileSize, "max-file-size", safefs.DefaultMaxFileSize, "Maximum bytes read per file")
	fs.BoolVar(&cfg.FollowSymlinks, "follow-symlinks", false, "Follow intra-root symbolic links with deduplication")
	fs.BoolVar(&cfg.ShowHeader, "header", false, "Include column headers in table output")
	fs.BoolVar(&cfg.IgnoreEmpty, "ignore-empty", false, "Exit 0 instead of 5 when directory scan finds no matching files")
	fs.BoolVar(&cfg.Strict, "strict", false, "Escalate read/parse errors (exit 4) above expired certificates (exit 3)")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Display application version and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, ExitOK, true
		}
		return cfg, ExitUsageError, true
	}

	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "Error: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		fs.Usage()
		return cfg, ExitUsageError, true
	}

	if err := ValidateConfig(&cfg); err != nil {
		fmt.Fprintln(stderr, "Error:", err)
		fs.Usage()
		return cfg, ExitUsageError, true
	}

	return cfg, ExitOK, false
}

// ValidateConfig validates and normalizes parsed CLI options.
func ValidateConfig(cfg *Config) error {
	cfg.Dir = strings.TrimSpace(cfg.Dir)
	cfg.File = strings.TrimSpace(cfg.File)
	cfg.Ext = strings.TrimSpace(cfg.Ext)

	if cfg.ShowVersion {
		return nil
	}

	if cfg.Dir == "" && cfg.File == "" {
		return errors.New("either -dir or -file must be specified")
	}
	if cfg.Dir != "" && cfg.File != "" {
		return errors.New("-dir and -file are mutually exclusive")
	}
	if cfg.Days < 0 || cfg.Days > checkcert.MaxExpiringDays {
		return fmt.Errorf("-days must be between 0 and %d", checkcert.MaxExpiringDays)
	}
	if cfg.MaxFileSize <= 0 {
		return errors.New("-max-file-size must be positive")
	}
	if cfg.Dir != "" {
		normExt, err := safefs.NormalizeExt(cfg.Ext)
		if err != nil {
			return fmt.Errorf("invalid -ext: %w", err)
		}
		cfg.Ext = normExt
	}
	return nil
}

// ResolveVersion returns ldflagsVersion if set, otherwise falls back to Go build info or "dev".
func ResolveVersion(ldflagsVersion string) string {
	if v := strings.TrimSpace(ldflagsVersion); v != "" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := strings.TrimSpace(info.Main.Version); v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}

// ResolveExitCode maps evaluation results and run state to a distinct diagnostic exit code.
func ResolveExitCode(reports []checkcert.Report, hadFatalErr bool, strict, ignoreEmpty bool) int {
	sum := checkcert.Summarize(reports)
	hasError := hadFatalErr || sum.Invalid > 0 || sum.Untrusted > 0
	hasExpired := sum.Expired > 0 || sum.NotYetValid > 0
	hasExpiring := sum.Expiring > 0

	if strict && hasError {
		return ExitError
	}
	if hasExpired {
		return ExitExpired
	}
	if hasError {
		return ExitError
	}
	if hasExpiring {
		return ExitExpiring
	}
	if len(reports) == 0 {
		if ignoreEmpty {
			return ExitOK
		}
		return ExitNoCerts
	}
	return ExitOK
}

// Run executes the CLI workflow against stdout and stderr, returning the final exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, ldflagsVersion string) int {
	cfg, code, handled := ParseArgs(args, stderr)
	if handled {
		return code
	}

	if cfg.ShowVersion {
		fmt.Fprintf(stdout, "checkcert %s\n", ResolveVersion(ldflagsVersion))
		return ExitOK
	}

	opts := checkcert.Options{
		ExpiringDays:   cfg.Days,
		Ext:            cfg.Ext,
		MaxFileSize:    cfg.MaxFileSize,
		FollowSymlinks: cfg.FollowSymlinks,
	}

	var (
		reports []checkcert.Report
		runErr  error
	)

	if cfg.Dir != "" {
		reports, runErr = checkcert.CheckDir(ctx, cfg.Dir, opts)
	} else {
		reports = checkcert.CheckFile(ctx, cfg.File, opts)
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		return ExitCancelled
	}

	if len(reports) > 0 || cfg.ShowHeader {
		if writeErr := checkcert.WriteReport(stdout, reports, checkcert.FormatOptions{
			Format:     checkcert.FormatTable,
			ShowHeader: cfg.ShowHeader,
		}); writeErr != nil {
			fmt.Fprintln(stderr, "Error writing report:", writeErr)
			return ExitError
		}
	}

	if runErr != nil {
		fmt.Fprintln(stderr, "Error:", runErr)
	}

	return ResolveExitCode(reports, runErr != nil, cfg.Strict, cfg.IgnoreEmpty)
}
