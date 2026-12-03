package golang

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kimata1007/codepolicy/internal/loader/golang"
)

func TestAnalyzeExtractsTypedDeclarations(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "context"
type Store interface { Find(context.Context, string) (string, error) }
type Entry struct { Name string }
func (e Entry) Get() string { return e.Name }
func Open(context.Context) (*Entry, error) { return nil, nil }
const Version = 1
`)

	result, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Syntax != "complete" || result.Coverage.Types != "complete" {
		t.Fatalf("coverage = %#v; diagnostics = %#v", result.Coverage, result.Diagnostics)
	}
	if len(result.Packages) != 1 || !result.Packages[0].TypeChecked {
		t.Fatalf("packages = %#v, want one type-checked package", result.Packages)
	}
	for name, kind := range map[string]string{"Store": "interface", "Entry": "type", "Name": "field", "Get": "method", "Open": "function", "Version": "const"} {
		if !hasDeclaration(result.Packages[0].Declarations, name, kind) {
			t.Errorf("missing declaration %q of kind %q in %#v", name, kind, result.Packages[0].Declarations)
		}
	}
}

func TestAnalyzeTypeChecksWorkspaceImports(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "shared.go", "package logging\ntype Logger struct{}\nfunc (Logger) Write(string) {}\n")
	writeSource(t, root, "app.go", "package app\nimport \"example.com/shared/logging\"\nfunc Run(l logging.Logger) { l.Write(\"audit\") }\n")

	result, err := Analyze(root, []golang.Package{
		{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}},
		{ImportPath: "example.com/shared/logging", Name: "logging", Files: []string{"shared.go"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Types != "complete" {
		t.Fatalf("coverage = %#v; diagnostics = %#v", result.Coverage, result.Diagnostics)
	}
	for _, pkg := range result.Packages {
		if !pkg.TypeChecked {
			t.Errorf("package %s was not type-checked", pkg.ImportPath)
		}
	}
}

func TestAnalyzeReportsSyntaxErrorsAsPartialCoverage(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "broken.go", "package app\nfunc broken( {\n")
	result, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"broken.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Syntax != "partial" || result.Coverage.Types != "partial" {
		t.Fatalf("coverage = %#v, want partial syntax and types", result.Coverage)
	}
	if len(result.Diagnostics) == 0 || result.Diagnostics[0].Code != "syntax_error" {
		t.Fatalf("diagnostics = %#v, want syntax_error", result.Diagnostics)
	}
}

func TestAnalyzeRejectsSourcePathsOutsideRoot(t *testing.T) {
	root := t.TempDir()
	if _, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"../outside.go"}}}); err == nil {
		t.Fatal("Analyze() accepted a source path outside the repository root")
	}
}

func writeSource(t *testing.T, root, name, source string) {
	t.Helper()
	filename := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hasDeclaration(declarations []Declaration, name, kind string) bool {
	for _, declaration := range declarations {
		if declaration.Name == name && declaration.Kind == kind && declaration.Type != "" {
			return true
		}
	}
	return false
}
