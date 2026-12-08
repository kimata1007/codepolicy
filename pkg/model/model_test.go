package model

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestDecodeExamples(t *testing.T) {
	for _, name := range []string{"go", "typescript"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile("../../schemas/examples/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeJSON(data); err != nil {
				t.Fatalf("DecodeJSON() error = %v", err)
			}
		})
	}
}

func TestDecodeRejectsMalformedModels(t *testing.T) {
	valid := []byte(`{"metadata":{"schema_version":"0.1","generator":{"name":"test","version":"1"},"repository":{"root":"."},"languages":["go"],"analysis_conditions":{}},"nodes":{},"edges":[],"facts":[],"evidence":{},"coverage":[],"diagnostics":[]}`)
	tests := []struct {
		name string
		data []byte
	}{
		{name: "unknown field", data: bytes.Replace(valid, []byte(`"nodes":{}`), []byte(`"unknown":true,"nodes":{}`), 1)},
		{name: "duplicate key", data: bytes.Replace(valid, []byte(`"nodes":{}`), []byte(`"nodes":{},"nodes":{}`), 1)},
		{name: "trailing value", data: append(append([]byte(nil), valid...), []byte(` {}`)...)},
		{name: "nil required collection", data: bytes.Replace(valid, []byte(`"edges":[]`), []byte(`"edges":null`), 1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := DecodeJSON(test.data); err == nil {
				t.Fatal("DecodeJSON() succeeded; want an error")
			}
		})
	}
}

func TestValidateRejectsBrokenReferencesAndUnsafePaths(t *testing.T) {
	model := validModel()
	model.Nodes["node:go:entry"] = Node{
		ID: "node:go:entry", Kind: "function", Name: "entry", Attributes: map[string]map[string]any{},
		EvidenceIDs: []string{"evidence:missing"}, Location: &Location{Path: "../../secret.go", StartLine: 1},
	}
	err := model.Validate()
	var issues ValidationErrors
	if !errors.As(err, &issues) {
		t.Fatalf("Validate() error type = %T, want ValidationErrors", err)
	}
	if len(issues) < 2 {
		t.Fatalf("Validate() returned %d issues, want at least 2", len(issues))
	}
	if !strings.Contains(err.Error(), "references missing evidence") || !strings.Contains(err.Error(), "repository") {
		t.Fatalf("Validate() error = %v, want reference and repository path issues", err)
	}
}

func TestDecodeReaderEnforcesSizeLimit(t *testing.T) {
	data := []byte(`{"metadata":{}}`)
	if _, err := DecodeReader(bytes.NewReader(data), int64(len(data)-1)); err == nil {
		t.Fatal("DecodeReader() succeeded for oversized input")
	}
	if _, err := DecodeReader(bytes.NewReader(data), 0); err == nil {
		t.Fatal("DecodeReader() succeeded with a zero limit")
	}
}

func TestCanonicalJSONIsStableAndDoesNotMutateInput(t *testing.T) {
	model := validModel()
	model.Metadata.Languages = []string{"typescript", "go"}
	model.Coverage = []Coverage{
		{Feature: "syntax", Scope: "repository", Status: "complete"},
		{Feature: "source_files", Scope: "repository", Status: "complete"},
	}
	first, err := CanonicalJSON(model)
	if err != nil {
		t.Fatal(err)
	}
	second, err := CanonicalJSON(model)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("CanonicalJSON() differs across calls:\n%s\n%s", first, second)
	}
	if model.Metadata.Languages[0] != "typescript" || model.Coverage[0].Feature != "syntax" {
		t.Fatal("CanonicalJSON() mutated its input")
	}
}

func TestMergeCombinesCoverageConservativelyAndDoesNotMutateInputs(t *testing.T) {
	left := validModel()
	left.Coverage = []Coverage{{Feature: "syntax", Scope: "repository", Status: "complete"}}
	right := validModel()
	right.Coverage = []Coverage{{Feature: "syntax", Scope: "repository", Status: "partial", ReasonCode: "unresolved", Reason: "dynamic code", UnresolvedCount: 1}}
	merged, err := Merge(left, right)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Coverage) != 1 || merged.Coverage[0].Status != "partial" || merged.Coverage[0].UnresolvedCount != 1 {
		t.Fatalf("merged coverage = %#v, want partial with one unresolved item", merged.Coverage)
	}
	if left.Coverage[0].Status != "complete" || right.Coverage[0].Status != "partial" {
		t.Fatal("Merge() mutated an input model")
	}
}

func TestMergePreservesEmptyNodeEvidenceArrays(t *testing.T) {
	input := validModel()
	input.Nodes["node:go:package"] = Node{ID: "node:go:package", Kind: "package", Name: "app", Language: "go", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}}
	merged, err := Merge(input)
	if err != nil {
		t.Fatal(err)
	}
	if merged.Nodes["node:go:package"].EvidenceIDs == nil {
		t.Fatal("Merge() converted an empty evidence array to null")
	}
}

func TestMergeCoverageMarksLanguageSpecificSupportAsPartial(t *testing.T) {
	left := validModel()
	left.Coverage = []Coverage{{Feature: "semantic_operations", Scope: "repository", Status: "complete"}}
	right := validModel()
	right.Coverage = []Coverage{{Feature: "semantic_operations", Scope: "repository", Status: "unsupported", ReasonCode: "not_implemented", Reason: "no analyzer support"}}
	merged, err := Merge(left, right)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Coverage) != 1 || merged.Coverage[0].Status != "partial" {
		t.Fatalf("merged coverage = %#v, want partial because one language is unsupported", merged.Coverage)
	}
}

func TestMergeRejectsConflictsAndIncompatibleMetadata(t *testing.T) {
	left := validModel()
	right := validModel()
	left.Nodes["node:go:item"] = Node{ID: "node:go:item", Kind: "type", Name: "Left", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}}
	right.Nodes["node:go:item"] = Node{ID: "node:go:item", Kind: "type", Name: "Right", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}}
	if _, err := Merge(left, right); err == nil || !strings.Contains(err.Error(), "conflicting node") {
		t.Fatalf("Merge() error = %v, want conflicting node", err)
	}
	right = validModel()
	right.Metadata.Repository.Revision = "other"
	if _, err := Merge(validModel(), right); err == nil || !strings.Contains(err.Error(), "incompatible metadata") {
		t.Fatalf("Merge() error = %v, want incompatible metadata", err)
	}
}

func TestStableIDUsesUnambiguousParts(t *testing.T) {
	first, err := StableID("edge", "ab", "c")
	if err != nil {
		t.Fatal(err)
	}
	second, err := StableID("edge", "a", "bc")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("StableID() collision for distinct parts: %q", first)
	}
	repeated, _ := StableID("edge", "ab", "c")
	if first != repeated {
		t.Fatalf("StableID() = %q, repeated call = %q", first, repeated)
	}
	if _, err := StableID("node", "x"); err == nil {
		t.Fatal("StableID() accepted unsupported prefix")
	}
}

func validModel() Model {
	return Model{
		Metadata: Metadata{
			SchemaVersion: SchemaVersion, Generator: Generator{Name: "test", Version: "1"},
			Repository: Repository{Root: "."}, Languages: []string{"go"}, AnalysisConditions: map[string]any{},
		},
		Nodes: map[string]Node{}, Edges: []Edge{}, Facts: []Fact{}, Evidence: map[string]Evidence{},
		Coverage: []Coverage{}, Diagnostics: []Diagnostic{},
	}
}
