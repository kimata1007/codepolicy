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

const darwinMemoryLimitScript = `requested="$1"
hard=$(ulimit -H -d) || exit 1
case "$hard" in
  unlimited) ulimit -S -d "$requested" || exit 1; ulimit -H -d "$requested" || exit 1 ;;
  *) if [ "$hard" -gt "$requested" ]; then ulimit -S -d "$requested" || exit 1; ulimit -H -d "$requested" || exit 1; else ulimit -S -d "$hard" || exit 1; fi ;;
esac
exec "$2"
`

// ApplyMemoryLimit verifies the data limit installed by WorkerCommand before
// exec, so the Go runtime starts under its final OS limit.
func ApplyMemoryLimit(limit uint64) error {
	var current unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_DATA, &current); err != nil {
		return fmt.Errorf("read process data limit: %w", err)
	}
	if current.Cur > limit || current.Max > limit {
		return fmt.Errorf("process data limit was not applied before worker startup (soft %d, hard %d, requested %d)", current.Cur, current.Max, limit)
	}
	return nil
}

// WorkerCommand lowers the shell's hard and soft data limits before exec so
// macOS applies the limit before the Go runtime reserves its address space.
func WorkerCommand(ctx context.Context, path string, limit uint64) *exec.Cmd {
	limitKB := strconv.FormatUint(limit/1024, 10)
	return exec.CommandContext(ctx, "/bin/bash", "-c", darwinMemoryLimitScript, "codepolicy-memory-limit", limitKB, path)
}
