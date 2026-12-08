package evaluator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
)

func TestEvaluatePassAndFailWithUnknown(t *testing.T) {
	system := evaluatorModel()
	policy := evaluatorPolicy(`package codepolicy.test
import rego.v1
result := {"violations": [], "unknowns": []}`)
	if got := Evaluate(context.Background(), policy, system); got.Status != StatusPass {
		t.Fatalf("Evaluate() status = %s, want PASS: %#v", got.Status, got)
	}

	policy.Module = `
package codepolicy.test
import rego.v1
result := {
  "violations": [{
    "message": "forbidden dependency",
    "subject": "edge:import",
    "related": ["node:package:domain"],
    "evidence": ["evidence:import"]
  }],
  "unknowns": [{
    "message": "dependency target is unresolved",
    "reason": "unresolved_dependency",
    "subject": "edge:import"
  }]
}`
	got := Evaluate(context.Background(), policy, system)
	if got.Status != StatusFail || len(got.Violations) != 1 || len(got.Unknowns) != 1 {
		t.Fatalf("Evaluate() = %#v, want FAIL with violation and unknown", got)
	}
	if len(got.Violations[0].Evidence) != 1 || got.Violations[0].Evidence[0].Location.Path != "domain.go" {
		t.Fatalf("violation evidence = %#v, want normalized model evidence", got.Violations[0].Evidence)
	}
}

func TestEvaluateCoverageAndErrorOutcomes(t *testing.T) {
	policy := evaluatorPolicy(`result := {"violations": [], "unknowns": []}`)

	incomplete := evaluatorModel()
	incomplete.Coverage[0].Status = "partial"
	incomplete.Coverage[0].ReasonCode = "parse_error"
	incomplete.Coverage[0].Reason = "some files could not be analyzed"
	got := Evaluate(context.Background(), policy, incomplete)
	if got.Status != StatusUnknown || len(got.CoverageDiagnostics) != 1 {
		t.Fatalf("partial coverage result = %#v, want UNKNOWN with diagnostic", got)
	}

	missing := evaluatorModel()
	missing.Coverage = []model.Coverage{}
	got = Evaluate(context.Background(), policy, missing)
	if got.Status != StatusUnknown || got.CoverageDiagnostics[0].Reason != "required_coverage_missing" {
		t.Fatalf("missing coverage result = %#v, want UNKNOWN", got)
	}

	failedCoverage := evaluatorModel()
	failedCoverage.Coverage[0].Status = "error"
	failedCoverage.Coverage[0].ReasonCode = "analysis_failed"
	failedCoverage.Coverage[0].Reason = "analyzer failed"
	got = Evaluate(context.Background(), policy, failedCoverage)
	if got.Status != StatusError || !strings.Contains(got.Error, "coverage") {
		t.Fatalf("error coverage result = %#v, want ERROR", got)
	}

	policy.Module = `package codepolicy.test
import rego.v1
result := {"violations": []}`
	got = Evaluate(context.Background(), policy, evaluatorModel())
	if got.Status != StatusError || !strings.Contains(got.Error, "unknowns") {
		t.Fatalf("malformed document result = %#v, want ERROR", got)
	}
}

func TestEvaluateRejectsUntrustedFindingShapes(t *testing.T) {
	for name, result := range map[string]string{
		"unknown field":              `{"violations": [{"message":"x", "subject":"edge:import", "evidence":["evidence:import"], "severity":"critical"}], "unknowns": []}`,
		"fabricated subject":         `{"violations": [{"message":"x", "subject":"node:invented", "evidence":["evidence:import"]}], "unknowns": []}`,
		"fabricated evidence":        `{"violations": [{"message":"x", "subject":"edge:import", "evidence":["evidence:invented"]}], "unknowns": []}`,
		"missing violation evidence": `{"violations": [{"message":"x", "subject":"edge:import"}], "unknowns": []}`,
		"missing unknown reason":     `{"violations": [], "unknowns": [{"message":"x", "subject":"edge:import"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			policy := evaluatorPolicy("result := " + result)
			got := Evaluate(context.Background(), policy, evaluatorModel())
			if got.Status != StatusError {
				t.Fatalf("Evaluate() = %#v, want ERROR", got)
			}
		})
	}
}

func TestEvaluateRejectsUndefinedAndInvalidRego(t *testing.T) {
	for name, module := range map[string]string{
		"undefined query": "package codepolicy.test\nimport rego.v1\n",
		"invalid module":  "package codepolicy.test\nresult := [",
	} {
		t.Run(name, func(t *testing.T) {
			policy := evaluatorPolicy(module)
			got := Evaluate(context.Background(), policy, evaluatorModel())
			if got.Status != StatusError {
				t.Fatalf("Evaluate() = %#v, want ERROR", got)
			}
			if strings.Contains(got.Error, module) {
				t.Fatalf("compile error leaked policy source: %q", got.Error)
			}
		})
	}
}

func TestEvaluateDisablesNetworkBuiltins(t *testing.T) {
	for name, module := range map[string]string{
		"http request": `package codepolicy.test
import rego.v1
response := http.send({"method": "get", "url": "http://127.0.0.1:1"})
	result := {"violations": [], "unknowns": []}`,
		"remote or file schema reference": `package codepolicy.test
import rego.v1
schema := json.verify_schema({"$ref": "file:///etc/passwd"})
result := {"violations": [], "unknowns": []}`,
	} {
		t.Run(name, func(t *testing.T) {
			policy := evaluatorPolicy(module)
			got := Evaluate(context.Background(), policy, evaluatorModel())
			if got.Status != StatusError || !strings.Contains(got.Error, "disabled built-in") {
				t.Fatalf("Evaluate() = %#v, want rejected external builtin", got)
			}
		})
	}
}

func TestEvaluateWithLimitsRejectsOversizedInputsAndInvalidLimits(t *testing.T) {
	policy := evaluatorPolicy(`package codepolicy.test
import rego.v1
result := {"violations": [], "unknowns": []}`)

	limits := DefaultLimits()
	limits.MaxInputBytes = 1
	got := EvaluateWithLimits(context.Background(), policy, evaluatorModel(), limits)
	if got.Status != StatusError || !strings.Contains(got.Error, "input size limit") {
		t.Fatalf("oversized model result = %#v, want input-limit ERROR", got)
	}

	limits = DefaultLimits()
	limits.EvaluationTimeout = MaxEvaluationTimeout + 1
	got = EvaluateWithLimits(context.Background(), policy, evaluatorModel(), limits)
	if got.Status != StatusError || !strings.Contains(got.Error, "evaluation timeout") {
		t.Fatalf("invalid timeout result = %#v, want limits ERROR", got)
	}

	limits = DefaultLimits()
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	got = EvaluateWithLimits(expired, policy, evaluatorModel(), limits)
	if got.Status != StatusError || !strings.Contains(got.Error, "time limit") {
		t.Fatalf("expired context result = %#v, want time-limit ERROR", got)
	}
}

func evaluatorPolicy(module string) manifest.Policy {
	if !strings.HasPrefix(strings.TrimSpace(module), "package ") {
		module = "package codepolicy.test\nimport rego.v1\n" + module
	}
	return manifest.Policy{
		Manifest: manifest.Manifest{
			ID: "DB-01", Title: "Test policy", Query: "data.codepolicy.test.result", ModelVersion: model.SchemaVersion,
			Requires: []manifest.Requirement{{Feature: "dependencies", Scope: "repository", Coverage: "complete"}},
		},
		Module: module, Path: "test.rego",
	}
}

func evaluatorModel() model.Model {
	return model.Model{
		Metadata: model.Metadata{
			SchemaVersion: model.SchemaVersion, Generator: model.Generator{Name: "test", Version: "1"},
			Repository: model.Repository{Root: "."}, Languages: []string{"go"}, AnalysisConditions: map[string]any{},
		},
		Nodes: map[string]model.Node{
			"node:package:domain": {ID: "node:package:domain", Kind: "package", Name: "domain", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{"evidence:package"}},
		},
		Edges: []model.Edge{{ID: "edge:import", Kind: "depends_on", From: "node:package:domain", To: "node:package:domain", Provenance: "extracted", Certainty: "exact", EvidenceIDs: []string{"evidence:import"}, Attributes: map[string]map[string]any{}}},
		Facts: []model.Fact{},
		Evidence: map[string]model.Evidence{
			"evidence:package": {ID: "evidence:package", Kind: "source.declaration", Extractor: "test"},
			"evidence:import":  {ID: "evidence:import", Kind: "source.import", Extractor: "test", Location: &model.Location{Path: "domain.go", StartLine: 7}},
		},
		Coverage: []model.Coverage{{Feature: "dependencies", Scope: "repository", Status: "complete"}}, Diagnostics: []model.Diagnostic{},
	}
}
