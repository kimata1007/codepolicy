//go:build darwin

package sandbox

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// ApplyMemoryLimit validates the worker budget. Darwin has no usable per-
// process RLIMIT_DATA enforcement for this Go worker, so the parent monitors
// resident memory and kills the worker when it exceeds the budget.
func ApplyMemoryLimit(limit uint64) error {
	if limit == 0 {
		return fmt.Errorf("invalid process memory budget")
	}
	return nil
}

// ProcessMemoryExceeded reports whether the process resident set has exceeded
// the configured budget. ps reports RSS in KiB on macOS.
func ProcessMemoryExceeded(pid int, limit uint64) (bool, error) {
	output, err := exec.Command("/bin/ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return false, fmt.Errorf("read worker resident memory: %w", err)
	}
	fields := strings.Fields(string(output))
	if len(fields) != 1 {
		return false, fmt.Errorf("unexpected worker memory response")
	}
	kib, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return false, fmt.Errorf("parse worker resident memory: %w", err)
	}
	return kib > limit/1024, nil
}

// WorkerCommand creates the isolated evaluator worker process.
func WorkerCommand(ctx context.Context, path string, _ uint64) *exec.Cmd {
	return exec.CommandContext(ctx, path)
}
