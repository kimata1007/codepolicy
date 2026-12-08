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
