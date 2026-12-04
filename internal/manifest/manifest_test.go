package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kimata1007/codepolicy/pkg/model"
)

const validManifest = "id: ARCH-01\ntitle: Domain dependency boundary\nquery: data.codepolicy.architecture.domain_boundary.result\nmodel_version: \"0.1\"\nrequires:\n  - feature: dependencies\n    scope: repository\n    coverage: complete\n"

func TestDecodeValidManifestAndVersionCompatibility(t *testing.T) {
	manifest, err := Decode([]byte(validManifest))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.ID != "ARCH-01" || manifest.Requires[0].Feature != "dependencies" {
		t.Fatalf("manifest = %#v", manifest)
	}
	if err := ValidateCompatibility(manifest, model.Model{Metadata: model.Metadata{SchemaVersion: "0.1"}}); err != nil {
		t.Fatalf("ValidateCompatibility() = %v", err)
	}
	if err := ValidateCompatibility(manifest, model.Model{Metadata: model.Metadata{SchemaVersion: "0.2"}}); err == nil {
		t.Fatal("ValidateCompatibility() succeeded for a different model version")
	}
}

func TestDecodeRejectsUnknownDuplicateAndTrailingYAML(t *testing.T) {
	inputs := []string{
		strings.Replace(validManifest, "title:", "unexpected: true\ntitle:", 1),
		strings.Replace(validManifest, "title: Domain dependency boundary", "title: first\ntitle: second", 1),
		validManifest + "---\nid: ARCH-02\n",
	}
	for _, input := range inputs {
		if _, err := Decode([]byte(input)); err == nil {
			t.Errorf("Decode(%q) succeeded, want an error", input)
		}
	}
}

func TestDecodeRejectsInvalidManifestSemantics(t *testing.T) {
	for _, input := range []string{
		strings.Replace(validManifest, "id: ARCH-01", "id: arch-01", 1),
		strings.Replace(validManifest, "query: data.codepolicy.architecture.domain_boundary.result", "query: data.", 1),
		strings.Replace(validManifest, "feature: dependencies", "feature: invented_feature", 1),
		strings.Replace(validManifest, "coverage: complete", "coverage: partial", 1),
		strings.Replace(validManifest, "scope: repository", "scope: made_up_scope", 1),
	} {
		if _, err := Decode([]byte(input)); err == nil {
			t.Errorf("Decode(%q) succeeded, want validation error", input)
		}
	}
	withScopeID := strings.Replace(validManifest, "scope: repository", "scope: package\n    scope_id: node:package", 1)
	if _, err := Decode([]byte(withScopeID)); err != nil {
		t.Fatalf("Decode() rejected a scoped requirement with scope_id: %v", err)
	}
}

func TestLoadDirectoryPairsFilesAndSortsPolicies(t *testing.T) {
	directory := t.TempDir()
	writePolicyFiles(t, directory, "zeta", "id: ARCH-02\ntitle: Later\nquery: data.codepolicy.architecture.later.result\nmodel_version: \"0.1\"\nrequires:\n  - feature: syntax\n    scope: repository\n    coverage: complete\n")
	writePolicyFiles(t, directory, "alpha", validManifest)
	if err := os.WriteFile(filepath.Join(directory, "README.md"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	policies, err := LoadDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 2 || policies[0].Manifest.ID != "ARCH-01" || policies[1].Manifest.ID != "ARCH-02" {
		t.Fatalf("policies = %#v; want deterministic ID order", policies)
	}
	if !strings.Contains(policies[0].Module, "package codepolicy") {
		t.Fatalf("module = %q; want paired Rego contents", policies[0].Module)
	}
}

func TestLoadDirectoryRejectsDuplicateIDsMissingModulesAndEmptyDirectory(t *testing.T) {
	t.Run("duplicate IDs", func(t *testing.T) {
		directory := t.TempDir()
		writePolicyFiles(t, directory, "one", validManifest)
		writePolicyFiles(t, directory, "two", validManifest)
		if _, err := LoadDirectory(directory); err == nil || !strings.Contains(err.Error(), "duplicate policy id") {
			t.Fatalf("LoadDirectory() error = %v; want duplicate ID error", err)
		}
	})
	t.Run("missing module", func(t *testing.T) {
		directory := t.TempDir()
		if err := os.WriteFile(filepath.Join(directory, "orphan.yaml"), []byte(validManifest), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDirectory(directory); err == nil || !strings.Contains(err.Error(), "module") {
			t.Fatalf("LoadDirectory() error = %v; want missing module error", err)
		}
	})
	t.Run("empty directory", func(t *testing.T) {
		if _, err := LoadDirectory(t.TempDir()); err == nil {
			t.Fatal("LoadDirectory() succeeded for an empty directory")
		}
	})
}

func TestDecodeEnforcesManifestSizeLimit(t *testing.T) {
	input := append([]byte(validManifest), []byte(strings.Repeat("# padding\n", MaxManifestBytes/8))...)
	if _, err := Decode(input); err == nil {
		t.Fatal("Decode() succeeded for an oversized manifest")
	}
}

func writePolicyFiles(t *testing.T, directory, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name+".yaml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, name+".rego"), []byte("package codepolicy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}
