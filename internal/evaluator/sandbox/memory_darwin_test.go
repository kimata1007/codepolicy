//go:build darwin

package sandbox

import (
	"os"
	"testing"
)

func TestProcessMemoryExceeded(t *testing.T) {
	exceeded, err := ProcessMemoryExceeded(os.Getpid(), 1)
	if err != nil {
		t.Fatalf("ProcessMemoryExceeded() error = %v", err)
	}
	if !exceeded {
		t.Fatal("ProcessMemoryExceeded() = false for a 1-byte limit")
	}
}
