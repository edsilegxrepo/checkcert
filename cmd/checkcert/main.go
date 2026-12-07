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
