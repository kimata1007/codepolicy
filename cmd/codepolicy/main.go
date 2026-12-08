// Command codepolicy analyzes Go repositories and evaluates Rego policies.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/kimata1007/codepolicy/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
