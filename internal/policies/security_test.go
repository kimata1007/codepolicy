package policies

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
)

func TestSEC01FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-01 policy is missing")
	}
	tests := []struct {
		name         string
		body         string
		classifyAuth bool
		want         string
	}{
		{name: "protected route calls authentication", body: "func Authenticate(*http.Request) bool { return true }\nfunc Handle(w http.ResponseWriter, r *http.Request) { _ = Authenticate(r) }", classifyAuth: true, want: evaluator.StatusPass},
		{name: "protected route omits authentication", body: "func Handle(w http.ResponseWriter, r *http.Request) {}", want: evaluator.StatusFail},
		{name: "protected route has unresolved call", body: "var callback func(*http.Request) bool\nfunc Handle(w http.ResponseWriter, r *http.Request) { _ = callback(r) }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			contents := "package httpapi\nimport \"net/http\"\n" + test.body + "\nfunc Register() { http.HandleFunc(\"GET /orders\", Handle) }\n"
			writeReferenceSource(t, root, "internal/httpapi/http.go", contents)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/httpapi/http.go"},
				"values":   map[string]string{"authentication_required": "true"},
			}}
			if test.classifyAuth {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Authenticate", "path": "internal/httpapi/http.go"},
					"values":   map[string]string{"security_role": "authentication"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-01 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}
