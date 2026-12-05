package policies

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/kimata1007/codepolicy/internal/cli"
	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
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
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-02 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC03FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-03" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-03 policy is missing")
	}
	if _, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Capabilities(ast.CapabilitiesForThisVersion()),
	).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-03: %v", err)
	}
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "authorization failure returns before database update",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	if err := Authorize(); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			want: evaluator.StatusPass,
		},
		{
			name: "authorization failure path reaches database update",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	if err := Authorize(); err != nil {
		_ = err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			want: evaluator.StatusFail,
		},
		{
			name: "unchecked authorization result is unknown",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	_ = Authorize()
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
			declarations := []map[string]any{
				{
					"selector": map[string]string{"kind": "function", "name": "Update", "path": "internal/updates/updates.go"},
					"values":   map[string]string{"authorization_required": "true"},
				},
				{
					"selector": map[string]string{"kind": "function", "name": "Authorize", "path": "internal/updates/updates.go"},
					"values":   map[string]string{"security_role": "authorization"},
				},
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-03 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC04FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-04" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-04 policy is missing")
	}
	if _, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Capabilities(ast.CapabilitiesForThisVersion()),
	).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-04: %v", err)
	}
	tests := []struct {
		name               string
		body               string
		classifyPermission bool
		want               string
	}{
		{
			name: "administrator permission check guards update",
			body: `func HasAdminPermission() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	if err := HasAdminPermission(); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			classifyPermission: true,
			want:               evaluator.StatusPass,
		},
		{
			name: "administrator update without designated permission check is rejected",
			body: "func Update(db *sql.DB, ctx context.Context) error { _, err := db.ExecContext(ctx, \"UPDATE records SET value = 1\"); return err }",
			want: evaluator.StatusFail,
		},
		{
			name: "unchecked administrator permission result is unknown",
			body: `func HasAdminPermission() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	_ = HasAdminPermission()
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			classifyPermission: true,
			want:               evaluator.StatusUnknown,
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
				"values":   map[string]string{"admin_required": "true", "required_permission": "admin"},
			}}
			if test.classifyPermission {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "HasAdminPermission", "path": "internal/updates/updates.go"},
					"values":   map[string]string{"security_role": "permission_check", "permission": "admin"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-04 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC05FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-05" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-05 policy is missing")
	}
	if _, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Capabilities(ast.CapabilitiesForThisVersion()),
	).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-05: %v", err)
	}
	tests := []struct {
		name              string
		body              string
		classifyValidator bool
		want              string
	}{
		{
			name: "validated external value reaches database update",
			body: `var validationFailure error
func ValidateInput(input string) error { if input == "" { return validationFailure }; return nil }
func Update(input string, db *sql.DB, ctx context.Context) error {
	if err := ValidateInput(input); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = ?", input)
	return err
}`,
			classifyValidator: true,
			want:              evaluator.StatusPass,
		},
		{
			name: "external value reaches update without validation",
			body: `func Update(input string, db *sql.DB, ctx context.Context) error {
	_, err := db.ExecContext(ctx, "UPDATE records SET value = ?", input)
	return err
}`,
			want: evaluator.StatusFail,
		},
		{
			name: "unchecked validation result is unknown",
			body: `var validationFailure error
func ValidateInput(input string) error { if input == "" { return validationFailure }; return nil }
func Update(input string, db *sql.DB, ctx context.Context) error {
	_ = ValidateInput(input)
	_, err := db.ExecContext(ctx, "UPDATE records SET value = ?", input)
	return err
}`,
			classifyValidator: true,
			want:              evaluator.StatusUnknown,
		},
		{
			name: "validation call checks a different value",
			body: `var validationFailure error
func ValidateInput(input string) error { if input == "" { return validationFailure }; return nil }
func Update(input string, db *sql.DB, ctx context.Context) error {
	if err := ValidateInput("fixed"); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = ?", input)
	return err
}`,
			classifyValidator: true,
			want:              evaluator.StatusUnknown,
		},
		{
			name: "unclassified preceding call is unknown",
			body: `func Check(input string) error { return nil }
func Update(input string, db *sql.DB, ctx context.Context) error {
	if err := Check(input); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = ?", input)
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
				"values":   map[string]string{"external_input_validation_required": "true"},
			}}
			if test.classifyValidator {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "ValidateInput", "path": "internal/updates/updates.go"},
					"values":   map[string]string{"security_role": "input_validator"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-05 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func analyzeSecuritySource(t *testing.T, root string, declarations []map[string]any) model.Model {
	t.Helper()
	arguments := []string{"analyze"}
	if declarations != nil {
		config, err := json.Marshal(map[string]any{"version": "1", "classifications": declarations})
		if err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(root, "classifications.json")
		if err := os.WriteFile(configPath, config, 0o600); err != nil {
			t.Fatal(err)
		}
		arguments = append(arguments, "--classifications", configPath)
	}
	arguments = append(arguments, root)
	var stdout, stderr bytes.Buffer
	if code := cli.Run(context.Background(), arguments, &stdout, &stderr); code != 0 {
		t.Fatalf("analyze source: exit=%d stderr=%q", code, stderr.String())
	}
	system, err := model.DecodeJSON(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode analyzed System Model: %v", err)
	}
	return system
}

func securityFlowDebug(system model.Model) string {
	type summary struct {
		AuthorizationCalls []model.Edge `json:"authorization_calls"`
		ValidationCalls    []model.Edge `json:"validation_calls"`
		Writes             []model.Node `json:"writes"`
		RelevantNodes      []model.Node `json:"relevant_nodes"`
		RelevantEdges      []model.Edge `json:"relevant_edges"`
	}
	out := summary{}
	authorizationCallIDs := map[string]bool{}
	validationCallIDs := map[string]bool{}
	writeCallIDs := map[string]bool{}
	for _, edge := range system.Edges {
		if edge.Kind != "calls" {
			continue
		}
		target := system.Nodes[edge.To]
		if target.Attributes["codepolicy"]["security_role"] == "authorization" {
			out.AuthorizationCalls = append(out.AuthorizationCalls, edge)
			if id, ok := edge.Attributes["go"]["ssa_operation_id"].(string); ok {
				authorizationCallIDs[id] = true
			}
		}
		if target.Attributes["codepolicy"]["security_role"] == "input_validator" {
			out.ValidationCalls = append(out.ValidationCalls, edge)
			if id, ok := edge.Attributes["go"]["ssa_operation_id"].(string); ok {
				validationCallIDs[id] = true
			}
		}
	}
	for _, fact := range system.Facts {
		if fact.Kind != "database.write" {
			continue
		}
		operation := system.Nodes[fact.Subject]
		out.Writes = append(out.Writes, operation)
		if id, ok := operation.Attributes["codepolicy"]["ssa_operation_id"].(string); ok {
			writeCallIDs[id] = true
		}
	}
	for _, node := range system.Nodes {
		kind, _ := node.Attributes["go"]["kind"].(string)
		if authorizationCallIDs[node.Name] || validationCallIDs[node.Name] || writeCallIDs[node.Name] || kind == "ssa.BinOp" || kind == "ssa.If" {
			out.RelevantNodes = append(out.RelevantNodes, node)
		}
	}
	for _, edge := range system.Edges {
		from, to := system.Nodes[edge.From], system.Nodes[edge.To]
		fromKind, _ := from.Attributes["go"]["kind"].(string)
		toKind, _ := to.Attributes["go"]["kind"].(string)
		if authorizationCallIDs[from.Name] || validationCallIDs[from.Name] || validationCallIDs[to.Name] ||
			writeCallIDs[from.Name] || writeCallIDs[to.Name] ||
			fromKind == "ssa.BinOp" || fromKind == "ssa.If" || toKind == "ssa.BinOp" || toKind == "ssa.If" {
			out.RelevantEdges = append(out.RelevantEdges, edge)
		}
	}
	relevantValueIDs := map[string]bool{}
	for _, edge := range out.RelevantEdges {
		relevantValueIDs[edge.From] = true
		relevantValueIDs[edge.To] = true
	}
	for id := range relevantValueIDs {
		node := system.Nodes[id]
		if node.Kind == "language_specific.go_value" {
			out.RelevantNodes = append(out.RelevantNodes, node)
		}
	}
	encoded, _ := json.Marshal(out)
	return string(encoded)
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

func TestSEC06FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-06" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-06 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-06: %v", err)
	}
	tests := []struct{ name, body, want string }{
		{name: "certificate verification remains enabled", body: "func Update() *tls.Config { return &tls.Config{InsecureSkipVerify: false} }", want: evaluator.StatusPass},
		{name: "certificate verification is disabled", body: "func Update() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }", want: evaluator.StatusFail},
		{name: "dynamic certificate verification setting is unknown", body: "func Update(enabled bool) *tls.Config { return &tls.Config{InsecureSkipVerify: enabled} }", want: evaluator.StatusUnknown},
		{name: "direct assignment disables certificate verification", body: "func Update(config *tls.Config) { config.InsecureSkipVerify = true }", want: evaluator.StatusFail},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/updates/updates.go", "package updates\nimport \"crypto/tls\"\n"+test.body+"\n")
			system := analyzeSecuritySource(t, root, nil)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-06 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC07FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-07" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-07 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-07: %v", err)
	}
	tests := []struct{ name, url, want string }{
		{name: "classified communication uses HTTPS", url: "https://service.example.test/items", want: evaluator.StatusPass},
		{name: "classified communication uses plain HTTP", url: "http://service.example.test/items", want: evaluator.StatusFail},
		{name: "classified communication has dynamic protocol", url: "endpoint", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			body := "func Update() { _, _ = http.Get(" + strconv.Quote(test.url) + ") }"
			writeReferenceSource(t, root, "internal/updates/updates.go", "package updates\nimport \"net/http\"\n"+body+"\n")
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Update", "path": "internal/updates/updates.go"}, "values": map[string]string{"plaintext_http_forbidden": "true"}}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-07 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC08FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-08" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-08 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-08: %v", err)
	}
	tests := []struct {
		name, body         string
		classifyEncryption bool
		want               string
	}{
		{name: "classified encryption runs before database update", body: "func Encrypt(input string) string { return input }\nfunc Update(input string, db *sql.DB, ctx context.Context) error {\n\tencrypted := Encrypt(input)\n\t_, err := db.ExecContext(ctx, \"UPDATE records SET value = ?\", encrypted)\n\treturn err\n}", classifyEncryption: true, want: evaluator.StatusPass},
		{name: "database update omits required encryption", body: "func Update(input string, db *sql.DB, ctx context.Context) error { _, err := db.ExecContext(ctx, \"UPDATE records SET value = ?\", input); return err }", want: evaluator.StatusFail},
		{name: "unclassified call cannot prove encryption", body: "func Transform(input string) string { return input }\nfunc Update(input string, db *sql.DB, ctx context.Context) error {\n\tvalue := Transform(input)\n\t_, err := db.ExecContext(ctx, \"UPDATE records SET value = ?\", value)\n\treturn err\n}", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			contents := "package updates\nimport (\"context\"; \"database/sql\")\n" + test.body + "\n"
			writeReferenceSource(t, root, "internal/updates/updates.go", contents)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Update", "path": "internal/updates/updates.go"}, "values": map[string]string{"encryption_required": "true"}}}
			if test.classifyEncryption {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "function", "name": "Encrypt", "path": "internal/updates/updates.go"}, "values": map[string]string{"security_role": "encryption"}})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-08 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC09FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-09" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-09 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-09: %v", err)
	}
	const canary = "credential-canary-never-output"
	tests := []struct {
		name, source, want string
		classifyCredential bool
	}{
		{name: "environment sourced credential is accepted", source: "func Token() string { return os.Getenv(\"API_TOKEN\") }", want: evaluator.StatusPass},
		{name: "classified hard-coded credential is rejected", source: "var apiToken = " + strconv.Quote(canary), classifyCredential: true, want: evaluator.StatusFail},
		{name: "unclassified credential-like literal is unknown", source: "var apiKey = " + strconv.Quote(canary), want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			imports := ""
			if test.want == evaluator.StatusPass {
				imports = "import \"os\"\n"
			}
			writeReferenceSource(t, root, "internal/config/credentials.go", "package config\n"+imports+"func Configure() {}\n"+test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Configure", "path": "internal/config/credentials.go"},
				"values":   map[string]string{"security_role": "credential_provider"},
			}}
			if test.classifyCredential {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "language_specific.go_var", "name": "apiToken", "path": "internal/config/credentials.go"},
					"values":   map[string]string{"security_role": "credential"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-09 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
			serialized, err := json.Marshal(result)
			if err != nil {
				t.Fatalf("marshal result: %v", err)
			}
			if bytes.Contains(serialized, []byte(canary)) {
				t.Fatal("SEC-09 result exposed a credential literal")
			}
		})
	}
}

func TestSEC10FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-10" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-10 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-10: %v", err)
	}
	tests := []struct {
		name, body, want string
		hasCommand       bool
	}{
		{name: "classified untrusted input without a command is accepted", body: "func Run(input string) { _ = input }", want: evaluator.StatusPass},
		{name: "untrusted parameter passed directly to shell command is rejected", body: "func Run(input string) { _ = exec.Command(\"sh\", \"-c\", input) }", hasCommand: true, want: evaluator.StatusFail},
		{name: "indirect input flow to shell command is unknown", body: "func Run(input string) { command := input; _ = exec.Command(\"sh\", \"-c\", command) }", hasCommand: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			imports := ""
			if test.hasCommand {
				imports = "import \"os/exec\"\n"
			}
			writeReferenceSource(t, root, "internal/commands/commands.go", "package commands\n"+imports+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Run", "path": "internal/commands/commands.go"},
				"values":   map[string]string{"untrusted_input": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-10 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC11FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-11" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-11 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-11: %v", err)
	}
	tests := []struct {
		name, body, want    string
		classifyTenantCheck bool
	}{
		{name: "same tenant parameter is checked and used in database query", body: "func CheckTenant(tenantID string) error { return nil }\nfunc FindAccount(ctx context.Context, db *sql.DB, tenantID string) error { if err := CheckTenant(tenantID); err != nil { return err }; _, err := db.QueryContext(ctx, \"SELECT id FROM accounts WHERE tenant_id = ?\", tenantID); return err }", classifyTenantCheck: true, want: evaluator.StatusPass},
		{name: "tenant-scoped database access has no check", body: "func FindAccount(ctx context.Context, db *sql.DB, tenantID string) error { _, err := db.QueryContext(ctx, \"SELECT id FROM accounts WHERE tenant_id = ?\", tenantID); return err }", want: evaluator.StatusFail},
		{name: "unclassified tenant check is unknown", body: "func CheckTenant(tenantID string) error { return nil }\nfunc FindAccount(ctx context.Context, db *sql.DB, tenantID string) error { if err := CheckTenant(tenantID); err != nil { return err }; _, err := db.QueryContext(ctx, \"SELECT id FROM accounts WHERE tenant_id = ?\", tenantID); return err }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			contents := "package accounts\nimport (\"context\"; \"database/sql\")\n" + test.body + "\n"
			writeReferenceSource(t, root, "internal/accounts/accounts.go", contents)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "FindAccount", "path": "internal/accounts/accounts.go"},
				"values":   map[string]string{"tenant_scope_required": "true"},
			}}
			if test.classifyTenantCheck {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "CheckTenant", "path": "internal/accounts/accounts.go"},
					"values":   map[string]string{"security_role": "tenant_validation"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				var debugEdges []map[string]any
				for _, edge := range system.Edges {
					if edge.Kind == "calls" || edge.Attributes["go"]["data_flow_kind"] == "direct_call_argument" {
						debugEdges = append(debugEdges, map[string]any{
							"kind": edge.Kind, "from": system.Nodes[edge.From].Name, "from_id": edge.From,
							"to": system.Nodes[edge.To].Name, "to_id": edge.To, "attributes": edge.Attributes,
						})
					}
				}
				debug, _ := json.Marshal(debugEdges)
				t.Fatalf("SEC-11 from source = %s, want %s; result: %#v; edges: %s", result.Status, test.want, result, debug)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}
