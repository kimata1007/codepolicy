package typescript

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFindsProjectsAndSkipsDependencies(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"tsconfig.json", "packages/api/tsconfig.json", "node_modules/dependency/tsconfig.json", "dist/generated/tsconfig.json"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`{"compilerOptions":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Load(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"packages/api/tsconfig.json", "tsconfig.json"}
	if len(result.Configs) != len(want) {
		t.Fatalf("configs = %v, want %v", result.Configs, want)
	}
	for i := range want {
		if result.Configs[i] != want[i] {
			t.Fatalf("configs = %v, want %v", result.Configs, want)
		}
	}
}

func TestLoadRejectsMissingConfig(t *testing.T) {
	if _, err := Load(Options{Root: t.TempDir()}); err == nil {
		t.Fatal("Load succeeded without tsconfig.json")
	}
}
