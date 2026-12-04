//go:build !windows && !(aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris)

package sandbox

import (
	"context"
	"errors"
	"os/exec"
)

// ApplyMemoryLimit fails closed on operating systems without a supported
// process memory limit implementation.
func ApplyMemoryLimit(uint64) error {
	return errors.New("hard process memory limits are not supported on this operating system")
}

// WorkerCommand creates a worker process which will fail closed because the
// operating system has no supported memory limit implementation.
func WorkerCommand(ctx context.Context, path string, _ uint64) *exec.Cmd {
	return exec.CommandContext(ctx, path)
}
