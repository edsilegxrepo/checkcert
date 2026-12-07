// Command checkcert provides the CLI binary entrypoint for X.509 certificate auditing.
//
// OBJECTIVES:
// Wire OS signal cancellation (SIGINT/SIGTERM), forward CLI arguments and stdio streams to
// internal/cli.Run, and terminate with granular diagnostic exit codes.
//
// CORE COMPONENTS & DATA FLOW:
//   - main: signal.NotifyContext -> cli.Run -> os.Exit(code).
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/edsilegxrepo/checkcert/internal/cli"
)

// version is optionally injected at build time via -ldflags "-X main.version=...".
var version string

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, version)
	stop()
	os.Exit(code)
}
