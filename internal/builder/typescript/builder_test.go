package typescript

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	analyzer "github.com/kimata1007/codepolicy/internal/analyzer/typescript"
	loader "github.com/kimata1007/codepolicy/internal/loader/typescript"
	"github.com/kimata1007/codepolicy/pkg/model"
)

func TestBuildEndToEndTypeScriptSystemModel(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command(node, "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
	write("src/model.ts", "export interface User { id: string }\nexport function user(id: string): User { return { id } }\n")
	write("src/handler.ts", "import { user } from './model.js'\nexport const current = user('x')\n")
	repository, err := loader.Load(loader.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := analyzer.Analyze(context.Background(), analyzer.Options{Root: root, Configs: repository.Configs, Node: node})
	if err != nil {
		t.Fatal(err)
	}
	system, err := Build(model.Metadata{Repository: model.Repository{Root: "."}}, repository, analysis)
	if err != nil {
		t.Fatal(err)
	}
	if err := system.Validate(); err != nil {
		t.Fatalf("System Model is invalid: %v", err)
	}
	if len(system.Metadata.Languages) != 1 || system.Metadata.Languages[0] != "typescript" {
		t.Fatalf("languages = %v", system.Metadata.Languages)
	}
	var hasTypedDeclaration, hasDependency bool
	for _, item := range system.Nodes {
		if item.Name == "user" && item.Attributes["typescript"]["type"] != "" {
			hasTypedDeclaration = true
		}
	}
	for _, edge := range system.Edges {
		if edge.Kind == "depends_on" && edge.Certainty == "exact" {
			hasDependency = true
		}
	}
	if !hasTypedDeclaration || !hasDependency {
		t.Fatalf("typed declaration=%t resolved dependency=%t", hasTypedDeclaration, hasDependency)
	}
	first, err := model.CanonicalJSON(system)
	if err != nil {
		t.Fatal(err)
	}
	second, err := model.CanonicalJSON(system)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("System Model encoding is not deterministic")
	}
}
