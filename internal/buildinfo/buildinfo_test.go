package buildinfo

import (
	"runtime"
	"testing"
)

func TestGoVersion(t *testing.T) {
	if got, want := GoVersion(), runtime.Version(); got != want {
		t.Fatalf("GoVersion() = %q, want %q", got, want)
	}
}
