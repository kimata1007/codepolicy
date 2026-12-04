//go:build windows

package sandbox

import (
	"context"
	"fmt"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ApplyMemoryLimit assigns the current worker to a Windows Job Object with a
// hard per-process memory limit.
func ApplyMemoryLimit(limit uint64) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("create memory-limited job: %w", err)
	}
	defer windows.CloseHandle(job)

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	info.ProcessMemoryLimit = uintptr(limit)
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		return fmt.Errorf("configure memory-limited job: %w", err)
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		return fmt.Errorf("assign worker to memory-limited job: %w", err)
	}
	return nil
}

// WorkerCommand creates the Windows evaluator worker process.
func WorkerCommand(ctx context.Context, path string, _ uint64) *exec.Cmd {
	return exec.CommandContext(ctx, path)
}
