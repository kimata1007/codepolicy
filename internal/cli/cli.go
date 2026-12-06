// Package cli implements the CodePolicy command line interface and reporters.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kimata1007/codepolicy/internal/analyzer/golang"
	tsanalyzer "github.com/kimata1007/codepolicy/internal/analyzer/typescript"
	golangbuilder "github.com/kimata1007/codepolicy/internal/builder/golang"
	tsbuilder "github.com/kimata1007/codepolicy/internal/builder/typescript"
	"github.com/kimata1007/codepolicy/internal/classification"
	"github.com/kimata1007/codepolicy/internal/evaluator"
	goloader "github.com/kimata1007/codepolicy/internal/loader/golang"
	tsloader "github.com/kimata1007/codepolicy/internal/loader/typescript"
	"github.com/kimata1007/codepolicy/internal/openapi"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
)

const maxClassificationBytes = 1 << 20

// Run dispatches one CLI invocation. It returns the documented process exit
// code and writes all user-facing output to the supplied writers.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "analyze":
		return runAnalyze(ctx, args[1:], stdout, stderr)
	case "test":
		return runTest(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(output io.Writer) {
	fmt.Fprintln(output, `CodePolicy analyzes application source and evaluates Rego policies.

Usage:
  codepolicy analyze [--output FILE] [--classifications FILE] [PATH]
  codepolicy test --policy-dir DIR [--model FILE] [--format text|json] [PATH]

Exit codes: 0 accepted, 1 policy violation, 2 error, 3 unknown (rejected by default).
Use "codepolicy test --help" or "codepolicy analyze --help" for command options.`)
}

func runAnalyze(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("analyze", flag.ContinueOnError)
	set.SetOutput(stderr)
	outputPath := set.String("output", "-", "write the System Model to FILE, or - for stdout")
	classificationPath := set.String("classifications", "", "apply a JSON classification configuration")
	set.Usage = func() {
		fmt.Fprintln(stderr, "Usage: codepolicy analyze [--output FILE] [--classifications FILE] [PATH]")
		set.PrintDefaults()
	}
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if set.NArg() > 1 {
		fmt.Fprintln(stderr, "analyze accepts at most one repository path")
		return 2
	}
	root := "."
	if set.NArg() == 1 {
		root = set.Arg(0)
	}
	system, err := analyzeRepository(ctx, root)
	if err == nil && *classificationPath != "" {
		system, err = applyClassifications(system, *classificationPath)
	}
	if err != nil {
		fmt.Fprintf(stderr, "codepolicy analyze: %v\n", err)
		return 2
	}
	encoded, err := model.CanonicalJSON(system)
	if err != nil {
		fmt.Fprintln(stderr, "codepolicy analyze: could not encode System Model")
		return 2
	}
	if err := writeOutput(*outputPath, encoded, stdout); err != nil {
		fmt.Fprintf(stderr, "codepolicy analyze: %v\n", err)
		return 2
	}
	return 0
}

func runTest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.SetOutput(stderr)
	policyDir := set.String("policy-dir", "", "directory containing paired YAML manifests and Rego modules")
	modelPath := set.String("model", "", "evaluate a previously generated System Model JSON file")
	classificationPath := set.String("classifications", "", "apply a JSON classification configuration")
	format := set.String("format", "text", "report format: text or json")
	workerPath := set.String("worker", "", "path to the codepolicy-eval-worker executable")
	allowUnknown := set.Bool("allow-unknown", false, "return exit code 0 when results contain UNKNOWN but no FAIL or ERROR")
	memoryLimit := set.Uint64("memory-limit", evaluator.DefaultWorkerMemoryLimit, "per-policy worker memory limit in bytes")
	timeout := set.Duration("timeout", evaluator.DefaultEvaluationTimeout, "per-policy evaluation deadline")
	policyIDs := stringListFlag{}
	set.Var(&policyIDs, "policy-id", "evaluate only this policy ID (repeatable)")
	set.Usage = func() {
		fmt.Fprintln(stderr, "Usage: codepolicy test --policy-dir DIR [--model FILE] [options] [PATH]")
		set.PrintDefaults()
	}
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if set.NArg() > 1 {
		fmt.Fprintln(stderr, "test accepts at most one repository path")
		return 2
	}
	if *policyDir == "" {
		fmt.Fprintln(stderr, "test requires --policy-dir")
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintln(stderr, "--format must be text or json")
		return 2
	}
	if *memoryLimit < evaluator.MinWorkerMemoryLimit || *memoryLimit > evaluator.MaxWorkerMemoryLimit {
		fmt.Fprintf(stderr, "--memory-limit must be between %d and %d bytes\n", evaluator.MinWorkerMemoryLimit, evaluator.MaxWorkerMemoryLimit)
		return 2
	}
	if *timeout <= 0 || *timeout > evaluator.MaxEvaluationTimeout {
		fmt.Fprintf(stderr, "--timeout must be between 1ns and %s\n", evaluator.MaxEvaluationTimeout)
		return 2
	}

	var system model.Model
	var err error
	if *modelPath != "" {
		system, err = readModel(*modelPath)
	} else {
		root := "."
		if set.NArg() == 1 {
			root = set.Arg(0)
		}
		system, err = analyzeRepository(ctx, root)
	}
	if err == nil && *classificationPath != "" {
		system, err = applyClassifications(system, *classificationPath)
	}
	if err != nil {
		fmt.Fprintf(stderr, "codepolicy test: %v\n", err)
		return 2
	}
	policies, err := manifest.LoadDirectory(*policyDir)
	if err != nil {
		fmt.Fprintln(stderr, "codepolicy test: policy manifests or Rego modules could not be loaded")
		return 2
	}
	if len(policyIDs) != 0 {
		selected := make(map[string]bool, len(policyIDs))
		for _, id := range policyIDs {
			selected[id] = true
		}
		filtered := make([]manifest.Policy, 0, len(selected))
		for _, policy := range policies {
			if selected[policy.Manifest.ID] {
				filtered = append(filtered, policy)
				delete(selected, policy.Manifest.ID)
			}
		}
		if len(selected) != 0 {
			missing := make([]string, 0, len(selected))
			for id := range selected {
				missing = append(missing, id)
			}
			sort.Strings(missing)
			fmt.Fprintf(stderr, "codepolicy test: unknown policy IDs: %s\n", strings.Join(missing, ", "))
			return 2
		}
		policies = filtered
	}
	if len(policies) == 0 {
		fmt.Fprintln(stderr, "codepolicy test: no policies selected")
		return 2
	}
	if *workerPath == "" {
		*workerPath, err = findWorker()
		if err != nil {
			fmt.Fprintf(stderr, "codepolicy test: %v\n", err)
			return 2
		}
	}
	limits := evaluator.DefaultLimits()
	limits.EvaluationTimeout = *timeout
	var jsonReporter *jsonReportStream
	if *format == "json" {
		jsonReporter, err = startJSONReport(stdout, system.Metadata.SchemaVersion)
		if err != nil {
			fmt.Fprintln(stderr, "codepolicy test: could not start JSON report")
			return 2
		}
	}
	status := 0
	for _, policy := range policies {
		result := evaluator.EvaluateIsolated(ctx, *workerPath, policy, system, limits, *memoryLimit)
		if *format == "json" {
			err = jsonReporter.writeResult(result)
		} else {
			err = writeTextResult(stdout, policy.Manifest.Title, result)
		}
		if err != nil {
			fmt.Fprintln(stderr, "codepolicy test: could not write report")
			return 2
		}
		status = mergeExitCode(status, exitCode([]evaluator.Result{result}, *allowUnknown))
	}
	if *format == "json" {
		if err := jsonReporter.finish(system); err != nil {
			fmt.Fprintln(stderr, "codepolicy test: could not finish JSON report")
			return 2
		}
	}
	if *format == "text" {
		if err := writeTextDiagnostics(stdout, system); err != nil {
			fmt.Fprintln(stderr, "codepolicy test: could not write analysis diagnostics")
			return 2
		}
	}
	return status
}

func analyzeRepository(ctx context.Context, root string) (model.Model, error) {
	goRepository, goErr := goloader.Load(goloader.Options{Root: root})
	hasGo := goErr == nil
	if goErr != nil && !strings.Contains(goErr.Error(), "no go.mod or go.work module found") {
		return model.Model{}, fmt.Errorf("load Go repository: %w", goErr)
	}
	tsRepository, tsErr := tsloader.Load(tsloader.Options{Root: root})
	hasTypeScript := tsErr == nil
	if tsErr != nil && !strings.Contains(tsErr.Error(), "no tsconfig.json found under repository root") {
		return model.Model{}, fmt.Errorf("load TypeScript repository: %w", tsErr)
	}
	if !hasGo && !hasTypeScript {
		return model.Model{}, errors.New("repository contains neither a Go module/workspace nor a TypeScript tsconfig.json")
	}

	conditions := map[string]any{"dependency_mode": "offline"}
	if hasGo {
		conditions["goos"] = goRepository.Conditions.GOOS
		conditions["goarch"] = goRepository.Conditions.GOARCH
		conditions["go_version"] = goRepository.Conditions.GoVersion
		conditions["build_tags"] = append([]string(nil), goRepository.Conditions.BuildTags...)
	}
	if hasTypeScript {
		conditions["typescript_compiler_api"] = "6.0.x"
	}
	metadata := func(language string) model.Metadata {
		return model.Metadata{Generator: model.Generator{Name: "codepolicy", Version: "0.1.0-dev"}, Repository: model.Repository{Root: "."}, Languages: []string{language}, AnalysisConditions: conditions}
	}
	models := make([]model.Model, 0, 2)
	if hasGo {
		analysis, err := golang.Analyze(root, goRepository.Packages)
		if err != nil {
			return model.Model{}, fmt.Errorf("analyze Go source: %w", err)
		}
		calls := golang.BuildCallGraph(analysis)
		system, err := golangbuilder.Build(metadata("go"), goRepository, analysis, calls)
		if err != nil {
			return model.Model{}, fmt.Errorf("build Go System Model: %w", err)
		}
		models = append(models, system)
	}
	if hasTypeScript {
		analysis, err := tsanalyzer.Analyze(ctx, tsanalyzer.Options{Root: root, Configs: tsRepository.Configs})
		if err != nil {
			return model.Model{}, fmt.Errorf("analyze TypeScript source: %w", err)
		}
		system, err := tsbuilder.Build(metadata("typescript"), tsRepository, analysis)
		if err != nil {
			return model.Model{}, fmt.Errorf("build TypeScript System Model: %w", err)
		}
		models = append(models, system)
	}
	contracts, hasContracts, err := openapi.Load(root, metadata("openapi"))
	if err != nil {
		return model.Model{}, fmt.Errorf("load OpenAPI contracts: %w", err)
	}
	if hasContracts {
		models = append(models, contracts)
	}
	merged, err := model.Merge(models...)
	if err != nil {
		return model.Model{}, fmt.Errorf("merge language System Models: %w", err)
	}
	return merged, nil
}

func analyzeTypeScriptRepository(ctx context.Context, root string) (model.Model, error) {
	repository, err := tsloader.Load(tsloader.Options{Root: root})
	if err != nil {
		return model.Model{}, fmt.Errorf("load TypeScript repository: %w", err)
	}
	analysis, err := tsanalyzer.Analyze(ctx, tsanalyzer.Options{Root: root, Configs: repository.Configs})
	if err != nil {
		return model.Model{}, fmt.Errorf("analyze TypeScript source: %w", err)
	}
	system, err := tsbuilder.Build(model.Metadata{
		Generator:  model.Generator{Name: "codepolicy", Version: "0.1.0-dev"},
		Repository: model.Repository{Root: "."},
		Languages:  []string{"typescript"},
	}, repository, analysis)
	if err != nil {
		return model.Model{}, fmt.Errorf("build TypeScript System Model: %w", err)
	}
	return system, nil
}

func readModel(path string) (model.Model, error) {
	file, err := os.Open(path)
	if err != nil {
		return model.Model{}, fmt.Errorf("open System Model: %w", err)
	}
	defer file.Close()
	system, err := model.DecodeReader(file, evaluator.DefaultMaxInputBytes)
	if err != nil {
		return model.Model{}, errors.New("decode or validate System Model")
	}
	return system, nil
}

func applyClassifications(system model.Model, path string) (model.Model, error) {
	file, err := os.Open(path)
	if err != nil {
		return model.Model{}, fmt.Errorf("open classification config: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxClassificationBytes+1))
	if err != nil {
		return model.Model{}, fmt.Errorf("read classification config")
	}
	if len(data) > maxClassificationBytes {
		return model.Model{}, fmt.Errorf("classification config exceeds %d bytes", maxClassificationBytes)
	}
	config, err := classification.Decode(data)
	if err != nil {
		return model.Model{}, errors.New("decode classification config")
	}
	result, err := classification.Apply(system, config)
	if err != nil {
		return model.Model{}, errors.New("classification config is invalid or conflicts with the System Model")
	}
	return result, nil
}

func writeOutput(path string, data []byte, stdout io.Writer) error {
	if path == "-" {
		written, err := stdout.Write(data)
		if err == nil && written != len(data) {
			return io.ErrShortWrite
		}
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write System Model: %w", err)
	}
	return nil
}

func findWorker() (string, error) {
	name := "codepolicy-eval-worker"
	if filepath.Ext(os.Args[0]) == ".exe" {
		name += ".exe"
	}
	if executable, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(executable), name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate, nil
		}
	}
	if candidate, err := exec.LookPath(name); err == nil {
		return candidate, nil
	}
	return "", errors.New("could not find codepolicy-eval-worker; install it beside codepolicy or pass --worker")
}

func exitCode(results []evaluator.Result, allowUnknown bool) int {
	status := 0
	for _, result := range results {
		status = mergeExitCode(status, resultExitCode(result.Status, allowUnknown))
	}
	return status
}

func validResultStatus(status string) bool {
	return status == evaluator.StatusPass || status == evaluator.StatusFail || status == evaluator.StatusUnknown || status == evaluator.StatusError
}

func resultExitCode(status string, allowUnknown bool) int {
	switch status {
	case evaluator.StatusPass:
		return 0
	case evaluator.StatusFail:
		return 1
	case evaluator.StatusError:
		return 2
	case evaluator.StatusUnknown:
		if allowUnknown {
			return 0
		}
		return 3
	default:
		return 2
	}
}

func mergeExitCode(current, next int) int {
	if next == 2 || current == 2 {
		return 2
	}
	if next == 1 || current == 1 {
		return 1
	}
	if next == 3 || current == 3 {
		return 3
	}
	return 0
}

type stringListFlag []string

func (values *stringListFlag) String() string { return strings.Join(*values, ",") }
func (values *stringListFlag) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("policy ID must not be empty")
	}
	*values = append(*values, value)
	return nil
}

type report struct {
	SchemaVersion string             `json:"schema_version"`
	Results       []resultReport     `json:"results"`
	Diagnostics   []diagnosticReport `json:"diagnostics"`
}

type resultReport struct {
	PolicyID            string           `json:"policy_id"`
	Status              string           `json:"status"`
	Violations          []findingReport  `json:"violations"`
	Unknowns            []findingReport  `json:"unknowns"`
	CoverageDiagnostics []coverageReport `json:"coverage_diagnostics"`
	Error               string           `json:"error,omitempty"`
}

type findingReport struct {
	Message  string           `json:"message"`
	Subject  string           `json:"subject"`
	Related  []string         `json:"related,omitempty"`
	Evidence []evidenceReport `json:"evidence,omitempty"`
	Reason   string           `json:"reason,omitempty"`
}

type evidenceReport struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"`
	Location *model.Location `json:"location,omitempty"`
}

type coverageReport struct {
	Feature string `json:"feature"`
	Scope   string `json:"scope"`
	ScopeID string `json:"scope_id,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
}

type diagnosticReport struct {
	Code     string          `json:"code"`
	Severity string          `json:"severity"`
	Location *model.Location `json:"location,omitempty"`
	Feature  string          `json:"feature,omitempty"`
	Scope    string          `json:"scope,omitempty"`
}

func writeJSONReport(output io.Writer, system model.Model, results []evaluator.Result) error {
	value := report{SchemaVersion: system.Metadata.SchemaVersion, Results: make([]resultReport, 0, len(results)), Diagnostics: make([]diagnosticReport, 0, len(system.Diagnostics))}
	for _, result := range results {
		value.Results = append(value.Results, toResultReport(result))
	}
	for _, diagnostic := range system.Diagnostics {
		value.Diagnostics = append(value.Diagnostics, diagnosticReport{Code: diagnostic.Code, Severity: diagnostic.Severity, Location: diagnosticLocation(system, diagnostic), Feature: diagnostic.Feature, Scope: diagnostic.Scope})
	}
	encoder := json.NewEncoder(output)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func toResultReport(result evaluator.Result) resultReport {
	item := resultReport{
		PolicyID: result.PolicyID, Status: result.Status, Error: result.Error,
		Violations:          make([]findingReport, 0, len(result.Violations)),
		Unknowns:            make([]findingReport, 0, len(result.Unknowns)),
		CoverageDiagnostics: make([]coverageReport, 0, len(result.CoverageDiagnostics)),
	}
	for _, finding := range result.Violations {
		item.Violations = append(item.Violations, toFindingReport(finding))
	}
	for _, finding := range result.Unknowns {
		item.Unknowns = append(item.Unknowns, toFindingReport(finding))
	}
	for _, coverage := range result.CoverageDiagnostics {
		item.CoverageDiagnostics = append(item.CoverageDiagnostics, coverageReport{Feature: coverage.Feature, Scope: coverage.Scope, ScopeID: coverage.ScopeID, Status: coverage.Status, Reason: "required coverage is unavailable"})
	}
	return item
}

type jsonReportStream struct {
	output io.Writer
	first  bool
}

func startJSONReport(output io.Writer, schemaVersion string) (*jsonReportStream, error) {
	encodedVersion, err := json.Marshal(schemaVersion)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(output, `{"schema_version":%s,"results":[`, encodedVersion); err != nil {
		return nil, err
	}
	return &jsonReportStream{output: output, first: true}, nil
}

func (stream *jsonReportStream) writeResult(result evaluator.Result) error {
	encoded, err := json.Marshal(toResultReport(result))
	if err != nil {
		return err
	}
	if !stream.first {
		if _, err := io.WriteString(stream.output, ","); err != nil {
			return err
		}
	}
	stream.first = false
	_, err = stream.output.Write(encoded)
	return err
}

func (stream *jsonReportStream) finish(system model.Model) error {
	diagnostics := make([]diagnosticReport, 0, len(system.Diagnostics))
	for _, diagnostic := range system.Diagnostics {
		diagnostics = append(diagnostics, diagnosticReport{Code: diagnostic.Code, Severity: diagnostic.Severity, Location: diagnosticLocation(system, diagnostic), Feature: diagnostic.Feature, Scope: diagnostic.Scope})
	}
	encoded, err := json.Marshal(diagnostics)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stream.output, "],\"diagnostics\":%s}\n", encoded)
	return err
}

func toFindingReport(finding evaluator.Finding) findingReport {
	result := findingReport{Message: finding.Message, Subject: finding.Subject, Related: append([]string(nil), finding.Related...), Evidence: make([]evidenceReport, 0, len(finding.Evidence)), Reason: finding.Reason}
	for _, evidence := range finding.Evidence {
		result.Evidence = append(result.Evidence, evidenceReport{ID: evidence.ID, Kind: evidence.Kind, Location: evidence.Location})
	}
	return result
}

func diagnosticLocation(system model.Model, diagnostic model.Diagnostic) *model.Location {
	for _, id := range diagnostic.EvidenceIDs {
		if evidence, ok := system.Evidence[id]; ok && evidence.Location != nil {
			location := *evidence.Location
			return &location
		}
	}
	return nil
}

func writeTextReport(output io.Writer, system model.Model, policies []manifest.Policy, results []evaluator.Result) {
	titles := make(map[string]string, len(policies))
	for _, policy := range policies {
		titles[policy.Manifest.ID] = policy.Manifest.Title
	}
	for _, result := range results {
		_ = writeTextResult(output, titles[result.PolicyID], result)
	}
	_ = writeTextDiagnostics(output, system)
}

func writeTextResult(output io.Writer, title string, result evaluator.Result) error {
	if _, err := fmt.Fprintf(output, "%s %s", result.PolicyID, result.Status); err != nil {
		return err
	}
	if title != "" {
		if _, err := fmt.Fprintf(output, " — %s", title); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(output); err != nil {
		return err
	}
	if result.Error != "" {
		if _, err := fmt.Fprintf(output, "  error: %s\n", result.Error); err != nil {
			return err
		}
	}
	for _, finding := range result.Violations {
		if err := writeFinding(output, "violation", finding); err != nil {
			return err
		}
	}
	for _, finding := range result.Unknowns {
		if err := writeFinding(output, "unknown", finding); err != nil {
			return err
		}
	}
	for _, coverage := range result.CoverageDiagnostics {
		if _, err := fmt.Fprintf(output, "  coverage: %s/%s %s — required coverage is unavailable\n", coverage.Feature, coverage.Scope, coverage.Status); err != nil {
			return err
		}
	}
	return nil
}

func writeTextDiagnostics(output io.Writer, system model.Model) error {
	for _, diagnostic := range system.Diagnostics {
		location := diagnosticLocation(system, diagnostic)
		if location != nil {
			if _, err := fmt.Fprintf(output, "analysis: %s %s:%d (%s)\n", diagnostic.Code, location.Path, location.StartLine, diagnostic.Severity); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(output, "analysis: %s (%s)\n", diagnostic.Code, diagnostic.Severity); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFinding(output io.Writer, label string, finding evaluator.Finding) error {
	if _, err := fmt.Fprintf(output, "  %s: %s [%s]\n", label, finding.Message, finding.Subject); err != nil {
		return err
	}
	for _, evidence := range finding.Evidence {
		if evidence.Location == nil {
			continue
		}
		if _, err := fmt.Fprintf(output, "    at %s:%d\n", evidence.Location.Path, evidence.Location.StartLine); err != nil {
			return err
		}
	}
	if finding.Reason != "" {
		if _, err := fmt.Fprintf(output, "    reason: %s\n", finding.Reason); err != nil {
			return err
		}
	}
	return nil
}
