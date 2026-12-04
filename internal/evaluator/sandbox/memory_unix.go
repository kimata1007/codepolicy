//go:build aix || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package sandbox

import (
	"context"
	"fmt"
	"os/exec"

	"golang.org/x/sys/unix"
)

// ApplyMemoryLimit sets a hard per-process data limit on supported Unix hosts.
func ApplyMemoryLimit(limit uint64) error {
	rlimit := &unix.Rlimit{Cur: limit, Max: limit}
	if err := unix.Setrlimit(unix.RLIMIT_DATA, rlimit); err != nil {
		return fmt.Errorf("set process data limit: %w", err)
	}
	return nil
}

// WorkerCommand creates the platform's standard evaluator worker process.
func WorkerCommand(ctx context.Context, path string, _ uint64) *exec.Cmd {
	return exec.CommandContext(ctx, path)
}
