//go:build darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"

	"golang.org/x/sys/unix"
)

const darwinMemoryLimitBytes uint64 = 2 << 30

const darwinMemoryLimitScript = `requested="$1"
ulimit -S -d "$requested" || exit 1
exec "$2"
`

// ApplyMemoryLimit verifies the Darwin process data ceiling installed by
// WorkerCommand before exec. The configured budget is enforced separately by
// the Go runtime memory limit because the process starts above smaller limits.
func ApplyMemoryLimit(limit uint64) error {
	if limit == 0 || limit > darwinMemoryLimitBytes {
		return errors.New("invalid process memory budget")
	}
	var current unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_DATA, &current); err != nil {
		return fmt.Errorf("read process data limit: %w", err)
	}
	if current.Cur > darwinMemoryLimitBytes {
		return fmt.Errorf("process data ceiling was not applied before worker startup (soft %d, hard %d)", current.Cur, current.Max)
	}
	return nil
}

// WorkerCommand lowers the shell's soft data limit before exec. The Go runtime
// then enforces the caller's lower managed-heap budget.
func WorkerCommand(ctx context.Context, path string, _ uint64) *exec.Cmd {
	limitKB := strconv.FormatUint(darwinMemoryLimitBytes/1024, 10)
	return exec.CommandContext(ctx, "/bin/bash", "-c", darwinMemoryLimitScript, "codepolicy-memory-limit", limitKB, path)
}
