package policies

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
		name, body, want, imports string
	}{
		{name: "no API response", body: "func Handle(data []byte) { _ = data }", want: evaluator.StatusPass},
		{name: "personal data written to response", body: "func Handle(w http.ResponseWriter, data []byte) { _, _ = w.Write(data) }", imports: "import \"net/http\"\n", want: evaluator.StatusFail},
		{name: "personal data written through http.Error", body: "func Handle(w http.ResponseWriter, data string) { http.Error(w, data, http.StatusBadRequest) }", imports: "import \"net/http\"\n", want: evaluator.StatusFail},
		{name: "personal data written with io.WriteString", body: "func Handle(w http.ResponseWriter, data string) { _, _ = io.WriteString(w, data) }", imports: "import (\"net/http\"; \"io\")\n", want: evaluator.StatusFail},
		{name: "JSON encoder response is not proven", body: "func Handle(w http.ResponseWriter, data []byte) { _ = json.NewEncoder(w).Encode(data) }", imports: "import (\"net/http\"; \"encoding/json\")\n", want: evaluator.StatusUnknown},
		{name: "masked response flow is not proven", body: "func mask(value string) string { return \"***\" }\nfunc Handle(w http.ResponseWriter, data string) { _, _ = w.Write([]byte(mask(data))) }", imports: "import \"net/http\"\n", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/contacts/contacts.go", "package contacts\n"+test.imports+test.body+"\n")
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

func TestDATA05FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-05" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-05 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-05: %v", err)
	}
	tests := []struct {
		name, source, imports, want string
		stores                      bool
	}{
		{name: "sensitive data is not stored", source: "func Store(data []byte) { _ = data }", want: evaluator.StatusPass},
		{name: "plaintext is stored directly", source: "func Store(data []byte) error { return os.WriteFile(\"data.bin\", data, 0600) }", imports: "import \"os\"\n", stores: true, want: evaluator.StatusFail},
		{name: "classified value is encrypted with AEAD before storage", source: "func Store(aead cipher.AEAD, nonce, data []byte) error {\n encrypted := aead.Seal(nil, nonce, data, nil)\n return os.WriteFile(\"data.bin\", encrypted, 0600)\n}", imports: "import (\"crypto/cipher\"; \"os\")\n", stores: true, want: evaluator.StatusPass},
		{name: "transformed value storage is not proven", source: "func Store(data []byte) error { transformed := append([]byte(nil), data...); return os.WriteFile(\"data.bin\", transformed, 0600) }", imports: "import \"os\"\n", stores: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/storage/storage.go", "package storage\n"+test.imports+test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Store", "path": "internal/storage/storage.go"},
				"values":   map[string]string{"sensitive_storage_input": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-05 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDATA06FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-06" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-06 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-06: %v", err)
	}
	tests := []struct {
		name, source, imports, want        string
		access, allowed, classifyComponent bool
	}{
		{name: "function without sensitive data access passes", source: "func Read() {}", want: evaluator.StatusPass},
		{name: "sensitive access is inside an allowed component", source: "func Read(path string) ([]byte, error) { return os.ReadFile(path) }", imports: "import \"os\"\n", access: true, allowed: true, classifyComponent: true, want: evaluator.StatusPass},
		{name: "sensitive access in a disallowed component fails", source: "func Read(path string) ([]byte, error) { return os.ReadFile(path) }", imports: "import \"os\"\n", access: true, classifyComponent: true, want: evaluator.StatusFail},
		{name: "unclassified component access is unknown", source: "func Read(path string) ([]byte, error) { return os.ReadFile(path) }", imports: "import \"os\"\n", access: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/finance/storage.go", "package finance\n"+test.imports+test.source+"\n")
			accessValue := "false"
			if test.access {
				accessValue = "true"
			}
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Read", "path": "internal/finance/storage.go"},
				"values":   map[string]string{"sensitive_data_access": accessValue},
			}}
			if test.classifyComponent {
				allowed := "false"
				if test.allowed {
					allowed = "true"
				}
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "package", "name": "example.test/app/internal/finance"},
					"values":   map[string]string{"component": "finance", "sensitive_data_access_allowed": allowed},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-06 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDATA07FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-07" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-07 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-07: %v", err)
	}
	tests := []struct {
		name, source, want string
		redis              bool
	}{
		{name: "function without cache storage passes", source: "func Store(data []byte) { _ = data }", want: evaluator.StatusPass},
		{name: "sensitive data stored in Redis fails", source: "func Store(ctx context.Context, client *redis.Client, data []byte) { client.Set(ctx, \"key\", data, 0) }", redis: true, want: evaluator.StatusFail},
		{name: "unresolved cache helper is unknown", source: "var cachePut func([]byte)\nfunc Store(data []byte) { cachePut(data) }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			goMod := "module example.test/app\n\ngo 1.23\n"
			imports := ""
			if test.redis {
				goMod = "module github.com/redis/go-redis/v9\n\ngo 1.23\n"
				writeReferenceSource(t, root, "client.go", "package redis\nimport (\"context\"; \"time\")\ntype Client struct{}\ntype StatusCmd struct{}\nfunc (*Client) Set(context.Context, string, any, time.Duration) *StatusCmd { return &StatusCmd{} }\n")
				imports = "import (\"context\"; \"github.com/redis/go-redis/v9\")\n"
			}
			writeReferenceSource(t, root, "go.mod", goMod)
			writeReferenceSource(t, root, "internal/cache/cache.go", "package cache\n"+imports+test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Store", "path": "internal/cache/cache.go"},
				"values":   map[string]string{"sensitive_cache_data": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-07 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDATA08FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DATA-08" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-08 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DATA-08: %v", err)
	}
	tests := []struct {
		name, source, want, service string
		request, personalData       bool
	}{
		{name: "personal data function without a request passes", source: "func Send(email string) { _ = email }", service: "true", personalData: true, want: evaluator.StatusPass},
		{name: "personal data sent to analytics service fails", source: "func Send(email string) { _, _ = http.Get(email) }", service: "true", request: true, personalData: true, want: evaluator.StatusFail},
		{name: "request destination without service classification is unknown", source: "func Send(email string) { _, _ = http.Get(email) }", request: true, personalData: true, want: evaluator.StatusUnknown},
		{name: "indirect personal data flow to analytics service is unknown", source: "func Send(email string) { value := email; _, _ = http.Get(value) }", service: "true", request: true, personalData: true, want: evaluator.StatusUnknown},
		{name: "known non-analytics request passes", source: "func Send(email string) { _, _ = http.Get(\"https://service.example.test\") }", service: "false", request: true, personalData: true, want: evaluator.StatusPass},
		{name: "unresolved call in analytics function is unknown", source: "var callback func(string)\nfunc Send(email string) { callback(email) }", service: "true", personalData: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			imports := ""
			if test.request {
				imports = "import \"net/http\"\n"
			}
			writeReferenceSource(t, root, "internal/analytics/send.go", "package analytics\n"+imports+test.source+"\n")
			values := map[string]string{}
			if test.personalData {
				values["personal_data_input"] = "true"
			}
			if test.service != "" {
				values["analytics_service"] = test.service
			}
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Send", "path": "internal/analytics/send.go"},
				"values":   values,
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DATA-08 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDATA01FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-01 policy is missing")
	}
	tests := []struct {
		name, body, want string
	}{
		{"personal data is not logged", "export function handle(email: string): void { void email; }", evaluator.StatusPass},
		{"personal data parameter is logged directly", "export function handle(email: string): void { console.log(email); }", evaluator.StatusFail},
		{"unrelated log value is not proven safe", "export function handle(email: string): void { console.log('safe'); }", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"ESNext\",\"moduleResolution\":\"bundler\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			writeReferenceSource(t, root, "src/contacts.ts", test.body)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "handle", "path": "src/contacts.ts"},
				"values":   map[string]string{"personal_data_input": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-01 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDATA02FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-02" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-02 policy is missing")
	}
	tests := []struct {
		name, body, want string
	}{
		{"credential is not logged", "export function handle(token: string): void { void token; }", evaluator.StatusPass},
		{"credential parameter is logged directly", "export function handle(token: string): void { console.log(token); }", evaluator.StatusFail},
		{"unrelated log value is not proven safe", "export function handle(token: string): void { console.log('safe'); }", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"ESNext\",\"moduleResolution\":\"bundler\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			writeReferenceSource(t, root, "src/auth.ts", test.body)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "handle", "path": "src/auth.ts"},
				"values":   map[string]string{"credential_input": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-02 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDATA03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-03" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-03 policy is missing")
	}
	tests := []struct {
		name, body, want string
	}{
		{"sensitive input is not sent", "export function send(data: string): void { void data; }", evaluator.StatusPass},
		{"sensitive input is used as request target", "export async function send(data: string): Promise<void> { await fetch(data); }", evaluator.StatusFail},
		{"transformed request target is unknown", "export async function send(data: string): Promise<void> { const url = 'https://service.example/' + data; await fetch(url); }", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"ESNext\",\"moduleResolution\":\"bundler\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			writeReferenceSource(t, root, "src/export.ts", test.body)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "send", "path": "src/export.ts"},
				"values":   map[string]string{"sensitive_external_input": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDATA04FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-04" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-04 policy is missing")
	}
	tests := []struct {
		name, body, want string
	}{
		{"personal data is not returned", "export function handle(response: Response, data: string): void { void response; void data; }", evaluator.StatusPass},
		{"personal data is returned directly", "export function handle(response: Response, data: string): void { response.json(data); }", evaluator.StatusFail},
		{"transformed response data is unknown", "export function handle(response: Response, data: string): void { const value = data; response.json(value); }", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"NodeNext\",\"moduleResolution\":\"NodeNext\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			writeReferenceSource(t, root, "node_modules/express/index.d.ts", `export interface Response { json<T>(body: T): Response; }
`)
			writeReferenceSource(t, root, "src/contacts.ts", `import type { Response } from "express";
`+test.body+`
`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "handle", "path": "src/contacts.ts"},
				"values":   map[string]string{"personal_data_input": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-04 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDATA05FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-05" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-05 policy is missing")
	}
	tests := []struct {
		name, body, want string
	}{
		{"sensitive input is not stored", "export async function store(data: Uint8Array): Promise<void> { void data; }", evaluator.StatusPass},
		{"sensitive input is written directly", "export async function store(data: Uint8Array): Promise<void> { await writeFile(\"data.bin\", data); }", evaluator.StatusFail},
		{"aliased storage value is unknown", "export async function store(data: Uint8Array): Promise<void> { const alias = data; await writeFile(\"data.bin\", alias); }", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"NodeNext\",\"moduleResolution\":\"NodeNext\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			writeReferenceSource(t, root, "node_modules/fs/promises/index.d.ts", "export function writeFile(path: string, data: string | Uint8Array): Promise<void>;\n")
			writeReferenceSource(t, root, "src/storage.ts", "import { writeFile } from \"fs/promises\";\n"+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "store", "path": "src/storage.ts"},
				"values":   map[string]string{"sensitive_storage_input": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-05 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDATA06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-06" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-06 policy is missing")
	}
	tests := []struct {
		name, body, want         string
		allowed, classifyPackage bool
	}{
		{name: "function without sensitive access passes", body: "export function read(path: string): void { void path; }", want: evaluator.StatusPass},
		{name: "allowed component access passes", body: "export async function read(path: string): Promise<Uint8Array> { return readFile(path); }", allowed: true, classifyPackage: true, want: evaluator.StatusPass},
		{name: "disallowed component access fails", body: "export async function read(path: string): Promise<Uint8Array> { return readFile(path); }", classifyPackage: true, want: evaluator.StatusFail},
		{name: "unclassified component access is unknown", body: "export async function read(path: string): Promise<Uint8Array> { return readFile(path); }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"NodeNext\",\"moduleResolution\":\"NodeNext\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			writeReferenceSource(t, root, "node_modules/fs/promises/index.d.ts", "export function readFile(path: string): Promise<Uint8Array>;\n")
			writeReferenceSource(t, root, "src/storage.ts", "import { readFile } from \"fs/promises\";\n"+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "read", "path": "src/storage.ts"},
				"values":   map[string]string{"sensitive_data_access": "true"},
			}}
			if test.classifyPackage {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "package", "name": "tsconfig.json"},
					"values":   map[string]string{"component": "finance", "sensitive_data_access_allowed": strconv.FormatBool(test.allowed)},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDATA07FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-07" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-07 policy is missing")
	}
	tests := []struct {
		name, body, want string
	}{
		{"function without cache storage passes", "export async function store(data: string): Promise<void> { void data; }", evaluator.StatusPass},
		{"sensitive data written to Redis cache fails", "const client = createClient(); export async function store(data: string): Promise<void> { await client.set(\"key\", data); }", evaluator.StatusFail},
		{"unresolved cache helper is unknown", "export function store(data: string): void { cachePut(data); }", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"NodeNext\",\"moduleResolution\":\"NodeNext\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			writeReferenceSource(t, root, "node_modules/redis/index.d.ts", "export interface RedisClient { set(key: string, value: string): Promise<void>; }\nexport function createClient(): RedisClient;\n")
			body := test.body
			if test.want == evaluator.StatusFail {
				body = "import { createClient } from \"redis\"; " + body
			}
			writeReferenceSource(t, root, "src/cache.ts", body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "store", "path": "src/cache.ts"},
				"values":   map[string]string{"sensitive_cache_data": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-07 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDATA08FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "data")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "DATA-08" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DATA-08 policy is missing")
	}
	tests := []struct {
		name, body, service, want string
	}{
		{"personal data function without a request passes", `export function send(email: string): void { void email; }`, "true", evaluator.StatusPass},
		{"personal data sent to analytics service fails", `export async function send(email: string): Promise<void> { await fetch(email); }`, "true", evaluator.StatusFail},
		{"request without service classification is unknown", `export async function send(email: string): Promise<void> { await fetch(email); }`, "", evaluator.StatusUnknown},
		{"indirect personal data flow to analytics service is unknown", `export async function send(email: string): Promise<void> { const value = email; await fetch(value); }`, "true", evaluator.StatusUnknown},
		{"known non-analytics request passes", `export async function send(email: string): Promise<void> { await fetch("https://service.example.test"); }`, "false", evaluator.StatusPass},
		{"unresolved call in analytics function is unknown", `export function send(email: string): void { analyticsSend(email); }`, "true", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/analytics.ts", test.body+"\n")
			values := map[string]string{"personal_data_input": "true"}
			if test.service != "" {
				values["analytics_service"] = test.service
			}
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "send", "path": "src/analytics.ts"},
				"values":   values,
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DATA-08 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}
