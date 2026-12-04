package evaluator

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEvaluateIsolatedUsesMemoryLimitedWorker(t *testing.T) {
	workerPath := filepath.Join(t.TempDir(), "codepolicy-eval-worker")
	if runtime.GOOS == "windows" {
		workerPath += ".exe"
	}
	build := exec.Command("go", "build", "-o", workerPath, "../../cmd/codepolicy-eval-worker")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build evaluator worker: %v\n%s", err, output)
	}

	got := EvaluateIsolated(
		context.Background(), workerPath, evaluatorPolicy(`package codepolicy.test
import rego.v1
result := {"violations": [], "unknowns": []}`), evaluatorModel(), DefaultLimits(), DefaultWorkerMemoryLimit,
	)
	if got.Status != StatusPass {
		t.Fatalf("EvaluateIsolated() = %#v, want PASS", got)
	}
}

func TestEvaluateIsolatedRejectsInvalidMemoryLimit(t *testing.T) {
	got := EvaluateIsolated(
		context.Background(), "unused", evaluatorPolicy(`package codepolicy.test
import rego.v1
result := {"violations": [], "unknowns": []}`), evaluatorModel(), DefaultLimits(), MinWorkerMemoryLimit-1,
	)
	if got.Status != StatusError || got.Error == "" {
		t.Fatalf("EvaluateIsolated() = %#v, want ERROR", got)
	}
}

func TestWorkerMemoryLimitRequiresValidEnvironment(t *testing.T) {
	t.Setenv(workerMemoryLimitEnv, "")
	if _, err := WorkerMemoryLimitFromEnv(); err == nil {
		t.Fatal("WorkerMemoryLimitFromEnv() accepted a missing limit")
	}
	t.Setenv(workerMemoryLimitEnv, "1")
	if _, err := WorkerMemoryLimitFromEnv(); err == nil {
		t.Fatal("WorkerMemoryLimitFromEnv() accepted an undersized limit")
	}
}
