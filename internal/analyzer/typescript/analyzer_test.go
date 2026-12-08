package typescript

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	loader "github.com/kimata1007/codepolicy/internal/loader/typescript"
)

func TestAnalyzeBuildsTypedCrossFileModel(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	check := exec.Command(node, "-e", "require.resolve('typescript')")
	if err := check.Run(); err != nil {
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
	write("tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
	write("src/domain.ts", "export interface Account { id: string }\nexport function loadAccount(id: string): Account { return { id } }\n")
	write("src/service.ts", "import { loadAccount } from './domain.js'\nexport const current = loadAccount('a')\n")
	write("src/never-run.ts", "throw new Error('CodePolicy must parse this file without executing it')\n")
	repository, err := loader.Load(loader.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := Analyze(context.Background(), Options{Root: root, Configs: repository.Configs, Node: node})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Syntax != "complete" || analysis.Types != "complete" || analysis.DependenciesCoverage != "complete" {
		t.Fatalf("coverage = syntax:%s types:%s dependencies:%s diagnostics:%v", analysis.Syntax, analysis.Types, analysis.DependenciesCoverage, analysis.Diagnostics)
	}
	if len(analysis.Files) != 3 || len(analysis.Dependencies) != 1 {
		t.Fatalf("files=%d dependencies=%d", len(analysis.Files), len(analysis.Dependencies))
	}
	var foundTypedFunction bool
	for _, declaration := range analysis.Declarations {
		if declaration.Name == "loadAccount" && strings.Contains(declaration.Type, "Account") {
			foundTypedFunction = true
		}
	}
	if !foundTypedFunction {
		t.Fatalf("typed function declaration not extracted: %+v", analysis.Declarations)
	}
}

func TestAnalyzeExtractsCallsControlFlowAndInterproceduralDataFlow(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command(node, "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "tsconfig.json"), []byte(`{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	source := "export function identity(input: string): string { return input }\n" +
		"export class Box { constructor(value: string) {} }\n" +
		"export function makeBox(value: string): Box { return new Box(value) }\n" +
		"export function dispatch(fn: (value: string) => string, value: string): string { return fn(value) }\n" +
		"export function handle(raw: string): string { const value = identity(raw); if (value.length > 0) { return value }; return '' }\n"
	if err := os.WriteFile(filepath.Join(root, "src", "flow.ts"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	repository, err := loader.Load(loader.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := Analyze(context.Background(), Options{Root: root, Configs: repository.Configs, Node: node})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.CallCoverage != "partial" || analysis.ControlFlowCoverage != "complete" || analysis.DataFlowCoverage != "partial" {
		t.Fatalf("coverage = calls:%s control:%s data:%s diagnostics:%v", analysis.CallCoverage, analysis.ControlFlowCoverage, analysis.DataFlowCoverage, analysis.Diagnostics)
	}
	foundCall, foundConstructor, foundDynamicUnknown, foundBranch, foundArgument, foundReturn := false, false, false, false, false, false
	for _, call := range analysis.Calls {
		if call.Resolution == "exact" && strings.Contains(call.Target, ":function:identity") {
			foundCall = true
		}
		if call.Resolution == "exact" && call.Kind == "constructor" && strings.Contains(call.Target, ":method:Box.constructor") {
			foundConstructor = true
		}
		if call.Resolution == "unknown" {
			foundDynamicUnknown = true
		}
	}
	for _, edge := range analysis.ControlFlowEdges {
		if edge.Kind == "branch" && (edge.Condition == "true" || edge.Condition == "false") {
			foundBranch = true
		}
	}
	for _, edge := range analysis.DataFlowEdges {
		foundArgument = foundArgument || edge.Kind == "call.argument"
		foundReturn = foundReturn || edge.Kind == "call.return"
	}
	if !foundCall || !foundConstructor || !foundDynamicUnknown || !foundBranch || !foundArgument || !foundReturn {
		t.Fatalf("call=%t constructor=%t dynamic_unknown=%t branch=%t argument=%t return=%t", foundCall, foundConstructor, foundDynamicUnknown, foundBranch, foundArgument, foundReturn)
	}
}
