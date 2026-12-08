package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/pkg/model"
)

func TestExitCodePriority(t *testing.T) {
	tests := []struct {
		name    string
		results []evaluator.Result
		allow   bool
		want    int
	}{
		{name: "pass", results: []evaluator.Result{{Status: evaluator.StatusPass}}, want: 0},
		{name: "unknown rejected by default", results: []evaluator.Result{{Status: evaluator.StatusUnknown}}, want: 3},
		{name: "unknown allowed", results: []evaluator.Result{{Status: evaluator.StatusUnknown}}, allow: true, want: 0},
		{name: "fail takes precedence over unknown", results: []evaluator.Result{{Status: evaluator.StatusUnknown}, {Status: evaluator.StatusFail}}, want: 1},
		{name: "error takes precedence over fail", results: []evaluator.Result{{Status: evaluator.StatusFail}, {Status: evaluator.StatusError}}, want: 2},
		{name: "invalid status is an error", results: []evaluator.Result{{Status: "BROKEN"}}, want: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := exitCode(test.results, test.allow); got != test.want {
				t.Fatalf("exitCode() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestJSONReportOmitsUntrustedEvidenceAttributesAndMessages(t *testing.T) {
	secret := "fixture-secret-value"
	system := model.Model{
		Metadata: model.Metadata{SchemaVersion: model.SchemaVersion},
		Evidence: map[string]model.Evidence{
			"evidence:one": {ID: "evidence:one", Kind: "call", Extractor: "test", Location: &model.Location{Path: "main.go", StartLine: 7}, Attributes: map[string]map[string]any{"source": {"literal": secret}}},
		},
		Diagnostics: []model.Diagnostic{{ID: "diagnostic:one", Severity: "warning", Code: "parse_error", Message: secret, EvidenceIDs: []string{"evidence:one"}}},
	}
	results := []evaluator.Result{{
		PolicyID: "SEC-01", Status: evaluator.StatusFail,
		Violations: []evaluator.Finding{{Message: "authentication is required", Subject: "node:api", Evidence: []model.Evidence{system.Evidence["evidence:one"]}}},
	}}
	var output bytes.Buffer
	if err := writeJSONReport(&output, system, results); err != nil {
		t.Fatalf("writeJSONReport() error = %v", err)
	}
	if strings.Contains(output.String(), secret) {
		t.Fatalf("JSON report leaked model data: %s", output.String())
	}
	if !strings.Contains(output.String(), "main.go") || !strings.Contains(output.String(), "parse_error") {
		t.Fatalf("JSON report omitted evidence location or diagnostic code: %s", output.String())
	}
}

func TestJSONReportStreamIsValidAndKeepsPolicyOrder(t *testing.T) {
	var output bytes.Buffer
	system := model.Model{Metadata: model.Metadata{SchemaVersion: model.SchemaVersion}}
	reporter, err := startJSONReport(&output, system.Metadata.SchemaVersion)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"API-01", "SEC-01"} {
		if err := reporter.writeResult(evaluator.Result{PolicyID: id, Status: evaluator.StatusPass}); err != nil {
			t.Fatal(err)
		}
	}
	if err := reporter.finish(system); err != nil {
		t.Fatal(err)
	}
	var decoded report
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatalf("streamed report is invalid JSON: %v\n%s", err, output.String())
	}
	if len(decoded.Results) != 2 || decoded.Results[0].PolicyID != "API-01" || decoded.Results[1].PolicyID != "SEC-01" {
		t.Fatalf("streamed report results = %#v, want stable policy order", decoded.Results)
	}
}

func TestAnalyzeCommandBuildsModelFromSource(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/app\n\ngo 1.23\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "package app\n\nfunc Add(a, b int) int { return a + b }\n"
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), []string{"analyze", root}, &stdout, &stderr); code != 0 {
		t.Fatalf("Run() = %d, stderr %q", code, stderr.String())
	}
	system, err := model.DecodeJSON(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode CLI model: %v", err)
	}
	found := false
	for _, node := range system.Nodes {
		if node.Kind == "file" && node.Name == "app.go" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("analyzed model does not contain app.go")
	}
}

func TestAnalyzeCommandBuildsModelFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "tsconfig.json"), []byte(`{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "app.ts"), []byte("export function greet(name: string): string { return name }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), []string{"analyze", root}, &stdout, &stderr); code != 0 {
		t.Fatalf("Run() = %d, stderr %q", code, stderr.String())
	}
	var system model.Model
	if err := json.Unmarshal(stdout.Bytes(), &system); err != nil {
		t.Fatalf("decode System Model: %v", err)
	}
	if len(system.Metadata.Languages) != 1 || system.Metadata.Languages[0] != "typescript" {
		t.Fatalf("languages = %v", system.Metadata.Languages)
	}
}

func TestAnalyzeRepositoryMergesGoAndTypeScriptSources(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/mixed\n\ngo 1.23\n")
	write("app.go", "package mixed\n\nfunc Add(a, b int) int { return a + b }\n")
	write("tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
	write("src/app.ts", "export function greet(name: string): string { return name }\n")
	system, err := analyzeRepository(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze mixed repository: %v", err)
	}
	if len(system.Metadata.Languages) != 2 || system.Metadata.Languages[0] != "go" || system.Metadata.Languages[1] != "typescript" {
		t.Fatalf("languages = %v", system.Metadata.Languages)
	}
	foundGo, foundTypeScript := false, false
	for _, node := range system.Nodes {
		if node.Kind == "file" && node.Name == "app.go" && node.Language == "go" {
			foundGo = true
		}
		if node.Kind == "file" && node.Name == "src/app.ts" && node.Language == "typescript" {
			foundTypeScript = true
		}
	}
	if !foundGo || !foundTypeScript {
		t.Fatalf("merged files: Go=%t TypeScript=%t", foundGo, foundTypeScript)
	}
	if err := system.Validate(); err != nil {
		t.Fatalf("merged System Model is invalid: %v", err)
	}
}
