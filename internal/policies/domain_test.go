package policies

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

func TestDOM01FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-01 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-01: %v", err)
	}
	tests := []struct {
		name, source, want string
	}{
		{name: "integer monetary arithmetic passes", source: "func Calculate(amount int64) int64 { return amount + 1 }", want: evaluator.StatusPass},
		{name: "floating-point monetary arithmetic fails", source: "func Calculate(amount float64) float64 { return amount * 1.1 }", want: evaluator.StatusFail},
		{name: "custom numeric type arithmetic is unknown", source: "type Money float64\nfunc Calculate(amount Money) Money { return amount + Money(0.01) }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/money/calc.go", "package money\n"+test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Calculate", "path": "internal/money/calc.go"},
				"values":   map[string]string{"monetary_calculation": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-01 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}
