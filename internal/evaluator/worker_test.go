package evaluator

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator/sandbox"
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
		request, _ := json.Marshal(WorkerRequest{Policy: evaluatorPolicy(`package codepolicy.test
import rego.v1
result := {"violations": [], "unknowns": []}`), System: evaluatorModel(), Limits: DefaultLimits(), MemoryLimit: DefaultWorkerMemoryLimit})
		command := sandbox.WorkerCommand(context.Background(), workerPath, DefaultWorkerMemoryLimit)
		command.Stdin = bytes.NewReader(request)
		command.Env = append(command.Environ(), workerMemoryLimitEnv+"=536870912")
		var stderr bytes.Buffer
		command.Stderr = &stderr
		_ = command.Run()
		t.Fatalf("EvaluateIsolated() = %#v, want PASS; worker stderr: %s", got, stderr.String())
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
