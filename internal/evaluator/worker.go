package evaluator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/kimata1007/codepolicy/internal/evaluator/sandbox"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
)

const (
	DefaultWorkerMemoryLimit uint64 = 512 << 20
	MinWorkerMemoryLimit     uint64 = 128 << 20
	MaxWorkerMemoryLimit     uint64 = 2 << 30
	maxWorkerPayload                = DefaultMaxInputBytes + manifest.MaxModuleBytes + (1 << 20)
	maxWorkerOutput                 = 16 << 20
	workerMemoryLimitEnv            = "CODEPOLICY_EVALUATOR_MEMORY_LIMIT"
)

// WorkerRequest is the bounded JSON protocol consumed by the evaluator worker.
type WorkerRequest struct {
	Policy      manifest.Policy `json:"policy"`
	System      model.Model     `json:"system"`
	Limits      Limits          `json:"limits"`
	MemoryLimit uint64          `json:"memory_limit"`
}

// EvaluateIsolated evaluates one policy in a child process with a platform-
// enforced or monitored memory budget. workerPath must name the separately
// built codepolicy-eval-worker executable; failure to constrain that process
// returns ERROR.
func EvaluateIsolated(ctx context.Context, workerPath string, policy manifest.Policy, system model.Model, limits Limits, memoryLimit uint64) Result {
	result := Result{
		PolicyID: policy.Manifest.ID, Status: StatusError,
		Violations: []Finding{}, Unknowns: []Finding{}, CoverageDiagnostics: []CoverageDiagnostic{},
	}
	if strings.TrimSpace(workerPath) == "" {
		result.Error = "evaluator worker path is required"
		return result
	}
	if memoryLimit < MinWorkerMemoryLimit || memoryLimit > MaxWorkerMemoryLimit {
		result.Error = fmt.Sprintf("worker memory limit must be between %d and %d bytes", MinWorkerMemoryLimit, MaxWorkerMemoryLimit)
		return result
	}
	if limits.EvaluationTimeout <= 0 || limits.EvaluationTimeout > MaxEvaluationTimeout || limits.MaxInputBytes <= 0 || limits.MaxInputBytes > DefaultMaxInputBytes {
		result.Error = "invalid evaluator limits"
		return result
	}
	inputBytes, err := json.Marshal(WorkerRequest{Policy: policy, System: system, Limits: limits, MemoryLimit: memoryLimit})
	if err != nil {
		result.Error = "encode isolated evaluator request"
		return result
	}
	if len(inputBytes) > maxWorkerPayload {
		result.Error = fmt.Sprintf("isolated evaluator request exceeds %d bytes", maxWorkerPayload)
		return result
	}
	if ctx == nil {
		ctx = context.Background()
	}
	workerContext, cancel := context.WithTimeout(ctx, limits.EvaluationTimeout)
	defer cancel()
	command := sandbox.WorkerCommand(workerContext, workerPath, memoryLimit)
	command.Stdin = bytes.NewReader(inputBytes)
	output := &limitedBuffer{limit: maxWorkerOutput}
	command.Stdout = output
	command.Stderr = io.Discard
	command.Env = append(os.Environ(), fmt.Sprintf("%s=%d", workerMemoryLimitEnv, memoryLimit))
	if err := command.Start(); err != nil {
		result.Error = "isolated policy evaluation failed"
		return result
	}
	wait := make(chan error, 1)
	go func() { wait <- command.Wait() }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var runErr error
	for {
		select {
		case runErr = <-wait:
			goto workerFinished
		case <-workerContext.Done():
			_ = command.Process.Kill()
			<-wait
			if errors.Is(workerContext.Err(), context.DeadlineExceeded) {
				result.Error = "isolated policy evaluation exceeded its time limit"
			} else {
				result.Error = "isolated policy evaluation was canceled"
			}
			return result
		case <-ticker.C:
			exceeded, monitorErr := sandbox.ProcessMemoryExceeded(command.Process.Pid, memoryLimit)
			if monitorErr != nil {
				_ = command.Process.Kill()
				<-wait
				result.Error = "unable to monitor isolated evaluator memory"
				return result
			}
			if exceeded {
				_ = command.Process.Kill()
				<-wait
				result.Error = "isolated policy evaluation exceeded its memory limit"
				return result
			}
		}
	}

workerFinished:
	if runErr != nil {
		if errors.Is(workerContext.Err(), context.DeadlineExceeded) {
			result.Error = "isolated policy evaluation exceeded its time limit"
		} else {
			result.Error = "isolated policy evaluation failed"
		}
		return result
	}
	if output.exceeded {
		result.Error = "isolated evaluator response exceeded its size limit"
		return result
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		result = Result{PolicyID: policy.Manifest.ID, Status: StatusError, Error: "decode isolated evaluator response"}
		return result
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		result = Result{PolicyID: policy.Manifest.ID, Status: StatusError, Error: "isolated evaluator response contains trailing data"}
		return result
	}
	if result.PolicyID != policy.Manifest.ID || !validStatus(result.Status) {
		result = Result{PolicyID: policy.Manifest.ID, Status: StatusError, Error: "isolated evaluator returned an invalid result"}
	}
	return result
}

// ServeWorker applies platform memory controls before reading policy or model
// data, then evaluates one JSON request and writes one JSON response.
func ServeWorker(input io.Reader, output io.Writer) error {
	limit, err := WorkerMemoryLimitFromEnv()
	if err != nil {
		return err
	}
	if err := SetWorkerRuntimeMemoryLimit(limit); err != nil {
		return err
	}
	requestBytes, err := io.ReadAll(io.LimitReader(input, maxWorkerPayload+1))
	if err != nil {
		return errors.New("read isolated evaluator request")
	}
	if len(requestBytes) > maxWorkerPayload {
		return fmt.Errorf("isolated evaluator request exceeds %d bytes", maxWorkerPayload)
	}
	var request WorkerRequest
	decoder := json.NewDecoder(bytes.NewReader(requestBytes))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(&request); err != nil {
		return errors.New("decode isolated evaluator request")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("isolated evaluator request contains trailing data")
	}
	if request.MemoryLimit != limit {
		return errors.New("isolated evaluator memory limit mismatch")
	}
	result := EvaluateWithLimits(context.Background(), request.Policy, request.System, request.Limits)
	encoded, err := json.Marshal(result)
	if err != nil {
		return errors.New("encode isolated evaluator response")
	}
	if len(encoded) > maxWorkerOutput {
		return errors.New("isolated evaluator response exceeds size limit")
	}
	if _, err := output.Write(append(encoded, '\n')); err != nil {
		return errors.New("write isolated evaluator response")
	}
	return nil
}

func validStatus(status string) bool {
	return status == StatusPass || status == StatusFail || status == StatusUnknown || status == StatusError
}

type limitedBuffer struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if b.Len()+len(data) > b.limit {
		b.exceeded = true
		return 0, fmt.Errorf("output size limit exceeded")
	}
	return b.Buffer.Write(data)
}

// WorkerMemoryLimitFromEnv is used by the worker executable to fail closed if
// the parent did not provide a valid memory budget.
func WorkerMemoryLimitFromEnv() (uint64, error) {
	value := os.Getenv(workerMemoryLimitEnv)
	if value == "" {
		return 0, errors.New("worker memory limit is missing")
	}
	limit, err := strconv.ParseUint(value, 10, 64)
	if err != nil || limit < MinWorkerMemoryLimit || limit > MaxWorkerMemoryLimit {
		return 0, errors.New("worker memory limit is invalid")
	}
	return limit, nil
}

// SetWorkerRuntimeMemoryLimit applies platform memory controls and configures
// the Go runtime target before the worker decodes a request.
func SetWorkerRuntimeMemoryLimit(limit uint64) error {
	if limit < MinWorkerMemoryLimit || limit > MaxWorkerMemoryLimit {
		return errors.New("invalid worker memory limit")
	}
	if err := sandbox.ApplyMemoryLimit(limit); err != nil {
		return fmt.Errorf("unable to enforce worker memory limit: %w", err)
	}
	debug.SetMemoryLimit(int64(limit * 3 / 4))
	return nil
}
