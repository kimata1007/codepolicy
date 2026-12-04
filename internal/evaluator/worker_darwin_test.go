//go:build darwin

package evaluator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestEvaluateIsolatedKillsWorkerOverMemoryBudget(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "memory_hog.go")
	workerPath := filepath.Join(dir, "memory-hog")
	program := `package main
import (
	"runtime"
	"time"
)
func main() {
	data := make([]byte, 192<<20)
	for i := range data { data[i] = 1 }
	time.Sleep(5 * time.Second)
	runtime.KeepAlive(data)
}`
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatalf("write worker fixture: %v", err)
	}
	build := exec.Command("go", "build", "-o", workerPath, source)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build memory worker: %v\n%s", err, output)
	}

	got := EvaluateIsolated(
		context.Background(), workerPath,
		evaluatorPolicy(`package codepolicy.test
import rego.v1
result := {"violations": [], "unknowns": []}`),
		evaluatorModel(), DefaultLimits(), MinWorkerMemoryLimit,
	)
	if got.Error != "isolated policy evaluation exceeded its memory limit" {
		t.Fatalf("EvaluateIsolated() error = %q, want memory-limit error", got.Error)
	}
}
