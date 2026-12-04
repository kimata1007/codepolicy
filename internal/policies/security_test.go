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
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC02FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-02" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-02 policy is missing")
	}
	if _, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Capabilities(ast.CapabilitiesForThisVersion()),
	).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-02: %v", err)
	}
	tests := []struct {
		name         string
		body         string
		classifyAuth bool
		want         string
	}{
		{
			name: "authorization precedes database update",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	if err := Authorize(); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			classifyAuth: true,
			want:         evaluator.StatusPass,
		},
		{
			name: "database update without authorization is rejected",
			body: "func Update(db *sql.DB, ctx context.Context) error { _, err := db.ExecContext(ctx, \"UPDATE records SET value = 1\"); return err }",
			want: evaluator.StatusFail,
		},
		{
			name: "unchecked authorization error is unknown",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	_ = Authorize()
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			classifyAuth: true,
			want:         evaluator.StatusUnknown,
		},
		{
			name: "unclassified preceding call is unknown",
			body: `func Check() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	if err := Check(); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			want: evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			contents := "package updates\nimport (\"context\"; \"database/sql\")\n" + test.body + "\n"
			writeReferenceSource(t, root, "internal/updates/updates.go", contents)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Update", "path": "internal/updates/updates.go"},
				"values":   map[string]string{"authorization_required": "true"},
			}}
			if test.classifyAuth {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Authorize", "path": "internal/updates/updates.go"},
					"values":   map[string]string{"security_role": "authorization"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-02 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func assertSecurityResultEvidence(t *testing.T, result evaluator.Result) {
	t.Helper()
	findings := append(append([]evaluator.Finding(nil), result.Violations...), result.Unknowns...)
	if result.Status == evaluator.StatusPass && len(findings) != 0 {
		t.Fatalf("PASS result has findings: %#v", findings)
	}
	if result.Status != evaluator.StatusPass && len(findings) == 0 {
		t.Fatalf("%s result has no findings", result.Status)
	}
	for _, finding := range findings {
		if len(finding.Evidence) == 0 {
			t.Fatalf("finding has no evidence: %#v", finding)
		}
		hasSourceLocation := false
		for _, evidence := range finding.Evidence {
			if evidence.Location != nil && evidence.Location.Path != "" && evidence.Location.StartLine > 0 {
				hasSourceLocation = true
				break
			}
		}
		if !hasSourceLocation {
			t.Fatalf("finding has no source-location evidence: %#v", finding)
		}
	}
}
