package policies

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

func TestArchitectureReferencePolicies(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	byID := make(map[string]manifest.Policy, len(policies))
	for _, policy := range policies {
		byID[policy.Manifest.ID] = policy
		if _, err := rego.New(
			rego.Query(policy.Manifest.Query),
			rego.Module(policy.Path, policy.Module),
			rego.Capabilities(ast.CapabilitiesForThisVersion()),
		).PrepareForEval(context.Background()); err != nil {
			t.Fatalf("compile %s: %v", policy.Manifest.ID, err)
		}
	}
	tests := []struct {
		id     string
		status string
		model  model.Model
	}{
		{"ARCH-01", evaluator.StatusPass, dependencyModel("domain", "application", "exact", "")},
		{"ARCH-01", evaluator.StatusFail, dependencyModel("domain", "persistence", "exact", "")},
		{"ARCH-01", evaluator.StatusUnknown, dependencyModel("domain", "", "exact", "")},
		{"ARCH-02", evaluator.StatusPass, callModel("handler", "use_case", "exact", false)},
		{"ARCH-02", evaluator.StatusFail, callModel("handler", "repository", "exact", false)},
		{"ARCH-02", evaluator.StatusUnknown, callModel("handler", "", "possible", false)},
		{"ARCH-03", evaluator.StatusPass, callModel("handler", "use_case", "exact", false)},
		{"ARCH-03", evaluator.StatusFail, callModel("handler", "", "exact", false)},
		{"ARCH-03", evaluator.StatusUnknown, callModel("handler", "", "exact", true)},
		{"ARCH-09", evaluator.StatusPass, dependencyModel("application", "allowed", "exact", "")},
		{"ARCH-09", evaluator.StatusFail, dependencyModel("application", "", "exact", "forbidden")},
		{"ARCH-09", evaluator.StatusUnknown, dependencyModel("application", "", "possible", "forbidden")},
	}
	for _, test := range tests {
		t.Run(test.id+"/"+test.status, func(t *testing.T) {
			policy, ok := byID[test.id]
			if !ok {
				t.Fatalf("policy %s is missing", test.id)
			}
			result := evaluator.EvaluateWithLimits(context.Background(), policy, test.model, evaluator.DefaultLimits())
			if result.Status != test.status {
				t.Fatalf("EvaluateWithLimits() status = %s, want %s; result: %#v", result.Status, test.status, result)
			}
		})
	}
}

func dependencyModel(sourceLayer, targetLayer, certainty, targetPolicy string) model.Model {
	attributes := func(layer, policy string) map[string]map[string]any {
		codepolicy := map[string]any{}
		if layer != "" {
			codepolicy["layer"] = layer
		}
		if policy != "" {
			codepolicy["policy"] = policy
		}
		return map[string]map[string]any{"codepolicy": codepolicy}
	}
	return referenceModel(
		map[string]model.Node{
			"node:source": {ID: "node:source", Kind: "package", Name: "source", Attributes: attributes(sourceLayer, ""), EvidenceIDs: []string{}},
			"node:target": {ID: "node:target", Kind: "package", Name: "target", Attributes: attributes(targetLayer, targetPolicy), EvidenceIDs: []string{}},
		},
		[]model.Edge{{ID: "edge:dependency", Kind: "depends_on", From: "node:source", To: "node:target", Provenance: "extracted", Certainty: certainty, EvidenceIDs: []string{"evidence:dependency"}, Attributes: map[string]map[string]any{}}},
		[]model.Fact{},
	)
}

func callModel(sourceRole, targetRole, certainty string, unresolved bool) model.Model {
	attributes := func(role string) map[string]map[string]any {
		codepolicy := map[string]any{}
		if role != "" {
			codepolicy["role"] = role
		}
		return map[string]map[string]any{"codepolicy": codepolicy}
	}
	nodes := map[string]model.Node{
		"node:source": {ID: "node:source", Kind: "function", Name: "Handle", Attributes: attributes(sourceRole), EvidenceIDs: []string{"evidence:source"}},
	}
	edges := []model.Edge{}
	facts := []model.Fact{}
	if targetRole != "" || certainty == "possible" || !unresolved {
		nodes["node:target"] = model.Node{ID: "node:target", Kind: "function", Name: "Target", Attributes: attributes(targetRole), EvidenceIDs: []string{"evidence:target"}}
	}
	if targetRole != "" || certainty == "possible" {
		edges = append(edges, model.Edge{ID: "edge:call", Kind: "calls", From: "node:source", To: "node:target", Provenance: "extracted", Certainty: certainty, EvidenceIDs: []string{"evidence:call"}, Attributes: map[string]map[string]any{}})
	}
	if unresolved {
		facts = append(facts, model.Fact{ID: "fact:unresolved", Kind: "call.unresolved", Subject: "node:source", Related: []string{}, Provenance: "extracted", Certainty: "unknown", EvidenceIDs: []string{"evidence:call"}, Attributes: map[string]map[string]any{}})
	}
	return referenceModel(nodes, edges, facts)
}

func referenceModel(nodes map[string]model.Node, edges []model.Edge, facts []model.Fact) model.Model {
	return model.Model{
		Metadata: model.Metadata{
			SchemaVersion: model.SchemaVersion,
			Generator:     model.Generator{Name: "reference-test", Version: "1"},
			Repository:    model.Repository{Root: "."},
			Languages:     []string{"go"}, AnalysisConditions: map[string]any{},
		},
		Nodes: nodes, Edges: edges, Facts: facts,
		Evidence: map[string]model.Evidence{
			"evidence:dependency": {ID: "evidence:dependency", Kind: "import", Extractor: "test"},
			"evidence:source":     {ID: "evidence:source", Kind: "declaration", Extractor: "test"},
			"evidence:target":     {ID: "evidence:target", Kind: "declaration", Extractor: "test"},
			"evidence:call":       {ID: "evidence:call", Kind: "call", Extractor: "test"},
		},
		Coverage: []model.Coverage{
			{Feature: "dependencies", Scope: "repository", Status: "complete"},
			{Feature: "call_graph", Scope: "repository", Status: "complete"},
		}, Diagnostics: []model.Diagnostic{},
	}
}
