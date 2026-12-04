package golang

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadResolvesWorkspaceAndImportMetadata(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.work", "go 1.24.0\n\nuse ./app\nuse ./shared\n")
	writeFile(t, root, "app/go.mod", "module example.com/app\n\ngo 1.24.0\n\nrequire example.com/thirdparty v1.2.3\n")
	writeFile(t, root, "app/main.go", "package app\nimport (\n \"fmt\"\n \"example.com/shared/logging\"\n \"example.com/thirdparty/client\"\n)\nfunc Run() { fmt.Println(logging.Name); client.Call() }\n")
	writeFile(t, root, "shared/go.mod", "module example.com/shared\n\ngo 1.24.0\n")
	writeFile(t, root, "shared/logging/logging.go", "package logging\nconst Name = \"audit\"\n")

	result, err := Load(Options{Root: root, GOOS: "linux", GOARCH: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Workspace == nil || len(result.Workspace.Modules) != 2 || len(result.Modules) != 2 {
		t.Fatalf("workspace/modules = %#v / %#v, want two modules", result.Workspace, result.Modules)
	}
	if result.Coverage.Status != "complete" {
		t.Fatalf("coverage = %#v, want complete", result.Coverage)
	}
	if got := findImport(result.Imports, "example.com/app", "fmt"); got == nil || got.Resolution != "standard_library" {
		t.Fatalf("fmt import = %#v among %#v, want standard_library", got, result.Imports)
	}
	if got := findImport(result.Imports, "example.com/app", "example.com/shared/logging"); got == nil || got.Resolution != "workspace" || got.ModulePath != "example.com/shared" {
		t.Fatalf("workspace import = %#v among %#v", got, result.Imports)
	}
	if got := findImport(result.Imports, "example.com/app", "example.com/thirdparty/client"); got == nil || got.Resolution != "external" || got.ModulePath != "example.com/thirdparty" {
		t.Fatalf("external import = %#v among %#v", got, result.Imports)
	}
}

func TestLoadAppliesBuildConditionsAndExclusions(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/app\n\ngo 1.24.0\n")
	writeFile(t, root, "main.go", "package app\nimport \"fmt\"\nfunc Run() { fmt.Println() }\n")
	writeFile(t, root, "linux.go", "//go:build linux\n\npackage app\nfunc LinuxOnly() {}\n")
	writeFile(t, root, "windows.go", "//go:build windows\n\npackage app\nfunc WindowsOnly() {}\n")
	writeFile(t, root, "internal/generated/ignore.go", "package generated\nfunc Ignore() {}\n")

	result, err := Load(Options{Root: root, GOOS: "linux", GOARCH: "amd64", Excludes: []string{"internal/..."}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 2 {
		t.Fatalf("loaded files = %#v, want main.go and linux.go", result.Files)
	}
	if result.Files[0].Path != "linux.go" {
		t.Fatalf("loaded files = %#v, want linux.go and main.go", result.Files)
	}
	if result.Coverage.Status != "partial" || result.Coverage.ReasonCode != "source_excluded" {
		t.Fatalf("coverage = %#v, want partial for configured exclusions", result.Coverage)
	}
	if result.Conditions.GOOS != "linux" || result.Conditions.GOARCH != "amd64" || len(result.Conditions.Excludes) != 1 {
		t.Fatalf("build conditions = %#v", result.Conditions)
	}
}

func TestLoadMarksUnresolvedImportsAsPartial(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/app\n\ngo 1.24.0\n")
	writeFile(t, root, "main.go", "package app\nimport \"example.com/notdeclared/pkg\"\n")

	result, err := Load(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Status != "partial" || result.Coverage.UnresolvedCount != 1 {
		t.Fatalf("coverage = %#v, want partial with one unresolved import", result.Coverage)
	}
	if got := findImport(result.Imports, "example.com/app", "example.com/notdeclared/pkg"); got == nil || got.Resolution != "unresolved" {
		t.Fatalf("unresolved import = %#v among %#v", got, result.Imports)
	}
}

func TestLoadEnforcesFileLimitAndRejectsEmptyRoot(t *testing.T) {
	if _, err := Load(Options{}); err == nil || !strings.Contains(err.Error(), "root is required") {
		t.Fatalf("Load(empty) error = %v", err)
	}
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/app\n\ngo 1.24.0\n")
	writeFile(t, root, "one.go", "package app\n")
	writeFile(t, root, "two.go", "package app\n")
	if _, err := Load(Options{Root: root, MaxFiles: 1}); err == nil || !strings.Contains(err.Error(), "maximum of 1 Go files") {
		t.Fatalf("Load(file limit) error = %v", err)
	}
}

func TestLoadBoundsModuleDiscovery(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/app\n\ngo 1.24.0\n")
	writeFile(t, root, "a/marker", "")
	writeFile(t, root, "b/marker", "")
	if _, err := Load(Options{Root: root, MaxEntries: 2}); err == nil || !strings.Contains(err.Error(), "during module discovery") {
		t.Fatalf("Load(entry limit) error = %v, want bounded module discovery error", err)
	}
}

func TestReadModuleConfigRejectsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks may require elevated privileges on Windows")
	}
	root := t.TempDir()
	outside := t.TempDir()
	writeFile(t, outside, "go.mod", "module example.com/outside\n")
	link := filepath.Join(root, "go.mod")
	if err := os.Symlink(filepath.Join(outside, "go.mod"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := readModuleConfig(link); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("readModuleConfig(symlink) error = %v, want regular-file rejection", err)
	}
}

func TestLoadReportsSymlinkWithoutFollowingIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks may require elevated privileges on Windows")
	}
	root := t.TempDir()
	outside := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/app\n\ngo 1.24.0\n")
	writeFile(t, outside, "secret.go", "package secret\n")
	if err := os.Symlink(outside, filepath.Join(root, "external")); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 0 {
		t.Fatalf("loaded files = %#v, want no files through symlink", result.Files)
	}
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "symlink_skipped" {
		t.Fatalf("diagnostics = %#v, want symlink_skipped", result.Diagnostics)
	}
}

func writeFile(t *testing.T, root, name, contents string) {
	t.Helper()
	filename := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func findImport(imports []Import, from, importPath string) *Import {
	for i := range imports {
		if imports[i].From == from && imports[i].Path == importPath {
			return &imports[i]
		}
	}
	return nil
}
