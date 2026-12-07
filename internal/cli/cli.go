// Package cli handles command-line flag parsing, validation, version resolution,
// and diagnostic exit-code calculation for the checkcert binary.
//
// OBJECTIVES:
// Decouple CLI parsing, exit-code precedence, and stdio formatting from package checkcert
// so both CLI subprocesses and library callers share one audited execution core.
//
// CORE COMPONENTS & DATA FLOW:
//   - ParseArgs / ValidateConfig: FlagSet parsing -> mutual-exclusion & bounds checks -> Config.
//   - ResolveSummaryExitCode: Maps Summary counters to granular diagnostic codes (0,1,2,3,4,5,130).
//   - Run / runStreamingNDJSON: Executes local/remote scans and streams or buffers formatted output.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"time"

	"github.com/edsilegxrepo/checkcert"
	"github.com/edsilegxrepo/checkcert/internal/safefs"
)

// --- 1. Exit Codes & Flag Types ---

// Granular diagnostic exit codes.
const (
	// ExitOK indicates all scanned certificates are valid and above the renewal threshold.
	ExitOK = 0
	// ExitUsageError indicates malformed flags, missing targets, or invalid option bounds.
	ExitUsageError = 1
	// ExitExpiring indicates at least one valid certificate expires within -days.
	ExitExpiring = 2
	// ExitExpired indicates at least one certificate is past NotAfter or before NotBefore.
	ExitExpired = 3
	// ExitError indicates file/network/parse failures, untrusted chains, or inaccessible dirs.
	ExitError = 4
	// ExitNoCerts indicates a scan completed cleanly but matched zero targets.
	ExitNoCerts = 5
	// ExitCancelled indicates interruption by SIGINT/SIGTERM or context cancellation.
	ExitCancelled = 130
)

// stringSliceFlag accumulates repeatable string CLI flags (such as -target).
type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(v string) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return errors.New("target cannot be empty")
	}
	*s = append(*s, trimmed)
	return nil
}

// --- 2. Configuration Parsing & Validation ---

// Config holds parsed and validated CLI options.
type Config struct {
	Dir            string
	File           string
	Targets        []string
	TargetsFile    string
	Ext            string
	Days           int
	MaxFileSize    int64
	Workers        int
	Timeout        time.Duration
	ServerName     string
	Insecure       bool
	CAFile         string
	Format         string
	Sort           string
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

	var targets stringSliceFlag
	fs.StringVar(&cfg.Dir, "dir", "", "Directory containing certificate files to scan recursively")
	fs.StringVar(&cfg.File, "file", "", "Single certificate file to check")
	fs.Var(&targets, "target", "Remote TLS endpoint host[:port] to check (repeatable)")
	fs.StringVar(&cfg.TargetsFile, "targets", "", "File containing remote host[:port] targets (one per line)")
	fs.StringVar(&cfg.Ext, "ext", ".pem", "File extension filter for directory scans (e.g., .pem, .crt)")
	fs.IntVar(&cfg.Days, "days", 30, "Warn when certificate expires within this many days (0..36500)")
	fs.Int64Var(&cfg.MaxFileSize, "max-file-size", safefs.DefaultMaxFileSize, "Maximum bytes read per file")
	fs.IntVar(&cfg.Workers, "workers", checkcert.DefaultWorkers(), "Maximum concurrent worker goroutines")
	fs.DurationVar(&cfg.Timeout, "timeout", checkcert.DefaultTimeout, "Dial and TLS handshake timeout for remote targets")
	fs.StringVar(&cfg.ServerName, "sni", "", "Override TLS SNI and verification hostname for remote targets")
	fs.BoolVar(&cfg.Insecure, "insecure", false, "Skip remote TLS chain and hostname verification")
	fs.StringVar(&cfg.CAFile, "ca-file", "", "Custom PEM/DER CA bundle for remote chain verification")
	fs.StringVar(&cfg.Format, "format", string(checkcert.FormatTable), "Output format: table, json, ndjson, or csv")
	fs.StringVar(&cfg.Sort, "sort", "", "Sort order: name, days, or status (defaults to name except streaming ndjson)")
	fs.BoolVar(&cfg.FollowSymlinks, "follow-symlinks", false, "Follow intra-root symbolic links with deduplication")
	fs.BoolVar(&cfg.ShowHeader, "header", false, "Include column headers in table or csv output")
	fs.BoolVar(&cfg.IgnoreEmpty, "ignore-empty", false, "Exit 0 instead of 5 when scan finds no matching targets")
	fs.BoolVar(&cfg.Strict, "strict", false, "Escalate read/parse/trust errors (exit 4) above expired certificates (exit 3)")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Display application version and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, ExitOK, true
		}
		return cfg, ExitUsageError, true
	}

	cfg.Targets = []string(targets)

	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "Error: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		fs.Usage()
		return cfg, ExitUsageError, true
	}

	if err := ValidateConfig(&cfg); err != nil {
		_, _ = fmt.Fprintln(stderr, "Error:", err)
		fs.Usage()
		return cfg, ExitUsageError, true
	}

	return cfg, ExitOK, false
}

// ValidateConfig validates and normalizes parsed CLI options.
func ValidateConfig(cfg *Config) error {
	cfg.Dir = strings.TrimSpace(cfg.Dir)
	cfg.File = strings.TrimSpace(cfg.File)
	cfg.TargetsFile = strings.TrimSpace(cfg.TargetsFile)
	cfg.Ext = strings.TrimSpace(cfg.Ext)
	cfg.ServerName = strings.TrimSpace(cfg.ServerName)
	cfg.CAFile = strings.TrimSpace(cfg.CAFile)
	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	cfg.Sort = strings.ToLower(strings.TrimSpace(cfg.Sort))

	if cfg.ShowVersion {
		return nil
	}

	hasDir := cfg.Dir != ""
	hasFile := cfg.File != ""
	hasRemote := len(cfg.Targets) > 0 || cfg.TargetsFile != ""

	modeCount := 0
	if hasDir {
		modeCount++
	}
	if hasFile {
		modeCount++
	}
	if hasRemote {
		modeCount++
	}
	if modeCount == 0 {
		return errors.New("either -dir, -file, -target, or -targets must be specified")
	}
	if modeCount > 1 {
		return errors.New("-dir, -file, and remote target flags (-target/-targets) are mutually exclusive")
	}

	if cfg.Days < 0 || cfg.Days > checkcert.MaxExpiringDays {
		return fmt.Errorf("-days must be between 0 and %d", checkcert.MaxExpiringDays)
	}
	if cfg.MaxFileSize <= 0 {
		return errors.New("-max-file-size must be positive")
	}
	if cfg.Workers <= 0 {
		return errors.New("-workers must be positive")
	}
	if cfg.Timeout <= 0 {
		return errors.New("-timeout must be positive")
	}

	switch checkcert.Format(cfg.Format) {
	case checkcert.FormatTable, checkcert.FormatJSON, checkcert.FormatNDJSON, checkcert.FormatCSV:
	default:
		return fmt.Errorf("invalid -format %q: must be table, json, ndjson, or csv", cfg.Format)
	}

	switch checkcert.SortBy(cfg.Sort) {
	case checkcert.SortNone, checkcert.SortName, checkcert.SortDays, checkcert.SortStatus:
	default:
		return fmt.Errorf("invalid -sort %q: must be name, days, or status", cfg.Sort)
	}

	if hasDir {
		normExt, err := safefs.NormalizeExt(cfg.Ext)
		if err != nil {
			return fmt.Errorf("invalid -ext: %w", err)
		}
		cfg.Ext = normExt
	}
	return nil
}

// ResolveVersion returns ldflagsVersion if set, otherwise falls back to Go build info or "dev".
//
// --- 3. Version & Exit-Code Resolution ---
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

// ResolveSummaryExitCode maps aggregated status counts and run state to a diagnostic exit code.
func ResolveSummaryExitCode(sum checkcert.Summary, hadFatalErr, strict, ignoreEmpty bool) int {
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
	if sum.Total == 0 {
		if ignoreEmpty {
			return ExitOK
		}
		return ExitNoCerts
	}
	return ExitOK
}

// ResolveExitCode maps evaluation results and run state to a distinct diagnostic exit code.
func ResolveExitCode(reports []checkcert.Report, hadFatalErr, strict, ignoreEmpty bool) int {
	return ResolveSummaryExitCode(checkcert.Summarize(reports), hadFatalErr, strict, ignoreEmpty)
}

// Run executes the CLI workflow against stdout and stderr, returning the final exit code.
//
// --- 4. Command Orchestration & Streaming ---
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, ldflagsVersion string) int {
	cfg, code, handled := ParseArgs(args, stderr)
	if handled {
		return code
	}

	if cfg.ShowVersion {
		if _, err := fmt.Fprintf(stdout, "checkcert %s\n", ResolveVersion(ldflagsVersion)); err != nil {
			_, _ = fmt.Fprintln(stderr, "Error writing version:", err)
			return ExitError
		}
		return ExitOK
	}

	opts := checkcert.Options{
		ExpiringDays:       cfg.Days,
		Ext:                cfg.Ext,
		MaxFileSize:        cfg.MaxFileSize,
		Workers:            cfg.Workers,
		FollowSymlinks:     cfg.FollowSymlinks,
		Timeout:            cfg.Timeout,
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: cfg.Insecure,
	}

	if cfg.CAFile != "" {
		pool, err := checkcert.LoadRootCAs(cfg.CAFile, cfg.FollowSymlinks)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "Error:", err)
			return ExitError
		}
		opts.RootCAs = pool
	}

	var targets []string
	if len(cfg.Targets) > 0 || cfg.TargetsFile != "" {
		targets = append(targets, cfg.Targets...)
		if cfg.TargetsFile != "" {
			fileTargets, err := checkcert.ReadTargetsFile(cfg.TargetsFile, cfg.MaxFileSize, cfg.FollowSymlinks)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "Error:", err)
				return ExitError
			}
			targets = append(targets, fileTargets...)
		}
	}

	format := checkcert.Format(cfg.Format)
	sortBy := checkcert.SortBy(cfg.Sort)

	// Stream NDJSON directly with O(1) memory when no explicit sort is requested.
	if format == checkcert.FormatNDJSON && sortBy == checkcert.SortNone && cfg.File == "" {
		return runStreamingNDJSON(ctx, cfg, targets, opts, stdout, stderr)
	}

	var (
		reports []checkcert.Report
		runErr  error
	)

	switch {
	case cfg.Dir != "":
		reports, runErr = checkcert.CheckDir(ctx, cfg.Dir, opts)
	case cfg.File != "":
		reports = checkcert.CheckFile(ctx, cfg.File, opts)
	default:
		reports, runErr = checkcert.CheckTargets(ctx, targets, opts)
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		return ExitCancelled
	}

	if len(reports) > 0 || cfg.ShowHeader || format == checkcert.FormatJSON {
		if writeErr := checkcert.WriteReport(stdout, reports, checkcert.FormatOptions{
			Format:     format,
			ShowHeader: cfg.ShowHeader,
			Sort:       sortBy,
		}); writeErr != nil {
			_, _ = fmt.Fprintln(stderr, "Error writing report:", writeErr)
			return ExitError
		}
	}

	if runErr != nil {
		_, _ = fmt.Fprintln(stderr, "Error:", runErr)
	}

	return ResolveExitCode(reports, runErr != nil, cfg.Strict, cfg.IgnoreEmpty)
}

// runStreamingNDJSON writes NDJSON records incrementally with O(1) memory while tracking Summary counts.
func runStreamingNDJSON(
	ctx context.Context,
	cfg Config,
	targets []string,
	opts checkcert.Options,
	stdout, stderr io.Writer,
) int {
	emitLine, err := checkcert.NewNDJSONStreamWriter(stdout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Error:", err)
		return ExitError
	}

	var (
		sum      checkcert.Summary
		writeErr error
	)
	emit := func(r checkcert.Report) {
		sum.Add(r)
		if writeErr == nil {
			writeErr = emitLine(r)
		}
	}

	var runErr error
	if cfg.Dir != "" {
		runErr = checkcert.StreamDir(ctx, cfg.Dir, opts, emit)
	} else {
		runErr = checkcert.StreamTargets(ctx, targets, opts, emit)
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		return ExitCancelled
	}
	if writeErr != nil {
		_, _ = fmt.Fprintln(stderr, "Error writing report:", writeErr)
		return ExitError
	}
	if runErr != nil {
		_, _ = fmt.Fprintln(stderr, "Error:", runErr)
	}
	return ResolveSummaryExitCode(sum, runErr != nil, cfg.Strict, cfg.IgnoreEmpty)
}
