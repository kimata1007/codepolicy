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

func TestDATA01FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-01 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-01: %v", err)
	}
	tests := []struct {
		name, body, want string
		logsPersonalData bool
	}{
		{
			name: "personal data is not logged",
			body: "func Handle(email string) { _ = email }",
			want: evaluator.StatusPass,
		},
		{
			name:             "personal data parameter is logged directly",
			body:             "func Handle(email string) { slog.Info(\"contact\", \"email\", email) }",
			logsPersonalData: true,
			want:             evaluator.StatusFail,
		},
		{
			name:             "aliased personal data logging is unknown",
			body:             "func Handle(email string) { value := email; slog.Info(\"contact\", \"email\", value) }",
			logsPersonalData: true,
			want:             evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			imports := ""
			if test.logsPersonalData {
				imports = "import \"log/slog\"\n"
			}
			writeReferenceSource(t, root, "internal/contacts/contacts.go", "package contacts\n"+imports+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/contacts/contacts.go"},
				"values":   map[string]string{"personal_data_input": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-01 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}
