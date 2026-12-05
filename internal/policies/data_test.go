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
			if result.Status != test.want && test.want == evaluator.StatusFail {
				for _, fact := range system.Facts {
					if fact.Kind == "api.response" {
						node := system.Nodes[fact.Subject]
						t.Logf("DATA-04 response node attributes=%#v fact attributes=%#v", node.Attributes, fact.Attributes)
					}
				}
				for _, edge := range system.Edges {
					if edge.Kind == "flows_to" {
						from, to := system.Nodes[edge.From], system.Nodes[edge.To]
						if edge.Attributes["go"]["data_flow_kind"] == "direct_call_argument" {
							t.Logf("DATA-04 direct flow from=%#v to=%#v", from.Attributes, to.Name)
						}
					}
				}
			}
			if result.Status != test.want {
				t.Fatalf("DATA-01 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDATA02FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-02" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-02 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-02: %v", err)
	}
	tests := []struct {
		name, body, want string
		logsCredential   bool
	}{
		{name: "credential input is not logged", body: "func Handle(token string) { _ = token }", want: evaluator.StatusPass},
		{name: "credential parameter is logged directly", body: "func Handle(token string) { slog.Info(\"request\", \"token\", token) }", logsCredential: true, want: evaluator.StatusFail},
		{name: "aliased credential logging is unknown", body: "func Handle(token string) { value := token; slog.Info(\"request\", \"token\", value) }", logsCredential: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			imports := ""
			if test.logsCredential {
				imports = "import \"log/slog\"\n"
			}
			writeReferenceSource(t, root, "internal/auth/auth.go", "package auth\n"+imports+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/auth/auth.go"},
				"values":   map[string]string{"credential_input": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-02 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDATA03FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-03" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-03 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-03: %v", err)
	}
	tests := []struct {
		name, body, want string
		sendsData        bool
	}{
		{name: "sensitive input is not sent", body: "func Send(data string) { _ = data }", want: evaluator.StatusPass},
		{name: "sensitive parameter is sent as request URL", body: "func Send(data string) { _, _ = http.Get(data) }", sendsData: true, want: evaluator.StatusFail},
		{name: "transformed external request target is unknown", body: "func Send(data string) { url := \"https://service.example.test/\" + data; _, _ = http.Get(url) }", sendsData: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			imports := ""
			if test.sendsData {
				imports = "import \"net/http\"\n"
			}
			writeReferenceSource(t, root, "internal/export/export.go", "package export\n"+imports+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Send", "path": "internal/export/export.go"},
				"values":   map[string]string{"sensitive_external_input": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-03 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDATA04FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-04" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-04 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-04: %v", err)
	}
	tests := []struct {
		name, body, want string
	}{
		{name: "no API response", body: "func Handle(data []byte) { _ = data }", want: evaluator.StatusPass},
		{name: "personal data written to response", body: "func Handle(w http.ResponseWriter, data []byte) { _, _ = w.Write(data) }", want: evaluator.StatusFail},
		{name: "personal data written through http.Error", body: "func Handle(w http.ResponseWriter, data string) { http.Error(w, data, http.StatusBadRequest) }", want: evaluator.StatusFail},
		{name: "masked response flow is not proven", body: "func mask(value string) string { return \"***\" }\nfunc Handle(w http.ResponseWriter, data string) { _, _ = w.Write([]byte(mask(data))) }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/contacts/contacts.go", "package contacts\nimport \"net/http\"\n"+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/contacts/contacts.go"},
				"values":   map[string]string{"personal_data_input": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-04 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}
