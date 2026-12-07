package policies

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/cli"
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
		{"ARCH-04", evaluator.StatusPass, operationModel("domain", "", "log.write")},
		{"ARCH-04", evaluator.StatusFail, operationModel("domain", "", "network.request")},
		{"ARCH-04", evaluator.StatusUnknown, operationModel("", "", "network.request")},
		{"ARCH-05", evaluator.StatusPass, operationModel("domain", "", "network.request")},
		{"ARCH-05", evaluator.StatusFail, operationModel("domain", "", "file.write")},
		{"ARCH-05", evaluator.StatusUnknown, operationModel("", "", "file.read")},
		{"ARCH-08", evaluator.StatusPass, operationModel("", "allowed", "database.read")},
		{"ARCH-08", evaluator.StatusFail, operationModel("", "forbidden", "database.write")},
		{"ARCH-07", evaluator.StatusPass, internalDependencyModel("example.test/app/pkg/one/consumer", "example.test/app/pkg/one/internal/secret", "exact")},
		{"ARCH-07", evaluator.StatusFail, internalDependencyModel("example.test/app/pkg/two", "example.test/app/pkg/one/internal/secret", "exact")},
		{"ARCH-07", evaluator.StatusUnknown, internalDependencyModel("example.test/app/pkg/two", "example.test/app/pkg/one/internal/secret", "unknown")},
		{"ARCH-06", evaluator.StatusPass, interfaceCallModel("interface", false)},
		{"ARCH-06", evaluator.StatusFail, interfaceCallModel("direct", false)},
		{"ARCH-06", evaluator.StatusUnknown, interfaceCallModel("", true)},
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

func TestArchitectureReferencePoliciesFromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch01 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-01" {
			arch01 = policy
		}
	}
	if arch01.Manifest.ID == "" {
		t.Fatal("ARCH-01 policy is missing")
	}

	tests := []struct {
		name       string
		target     string
		classifyTo string
		want       string
	}{
		{name: "allowed application dependency", target: "application", classifyTo: "application", want: evaluator.StatusPass},
		{name: "forbidden persistence dependency", target: "persistence", classifyTo: "persistence", want: evaluator.StatusFail},
		{name: "unclassified dependency target", target: "unclassified", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			targetImport := "example.test/app/internal/" + test.target
			writeReferenceSource(t, root, "internal/domain/domain.go", "package domain\nimport _ \""+targetImport+"\"\n")
			writeReferenceSource(t, root, "internal/"+test.target+"/target.go", "package "+test.target+"\n")

			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "package", "name": "example.test/app/internal/domain"}, "values": map[string]string{"layer": "domain"}},
			}
			if test.classifyTo != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "package", "name": targetImport},
					"values":   map[string]string{"layer": test.classifyTo},
				})
			}
			config, err := json.Marshal(map[string]any{"version": "1", "classifications": declarations})
			if err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(root, "classifications.json")
			if err := os.WriteFile(configPath, config, 0o600); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer
			if code := cli.Run(context.Background(), []string{"analyze", "--classifications", configPath, root}, &stdout, &stderr); code != 0 {
				t.Fatalf("analyze source: exit=%d stderr=%q", code, stderr.String())
			}
			system, err := model.DecodeJSON(stdout.Bytes())
			if err != nil {
				t.Fatalf("decode analyzed System Model: %v", err)
			}
			result := evaluator.EvaluateWithLimits(context.Background(), arch01, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("ARCH-01 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestArchitectureReferencePoliciesFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch01 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-01" {
			arch01 = policy
		}
	}
	if arch01.Manifest.ID == "" {
		t.Fatal("ARCH-01 policy is missing")
	}
	for _, test := range []struct {
		name       string
		target     string
		classifyTo string
		want       string
	}{
		{name: "allowed application dependency", target: "application", classifyTo: "application", want: evaluator.StatusPass},
		{name: "forbidden persistence dependency", target: "persistence", classifyTo: "persistence", want: evaluator.StatusFail},
		{name: "unclassified dependency target", target: "unclassified", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/domain.ts", `import "./`+test.target+`";
export function runDomain() {}`)
			writeReferenceSource(t, root, "src/"+test.target+".ts", "export const value = 1;\n")
			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "file", "name": "src/domain.ts", "path": "src/domain.ts"}, "values": map[string]string{"layer": "domain"}},
			}
			if test.classifyTo != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "file", "name": "src/" + test.target + ".ts", "path": "src/" + test.target + ".ts"},
					"values":   map[string]string{"layer": test.classifyTo},
				})
			}
			result := evaluateArchitectureSource(t, arch01, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-01 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				if test.id == "ARCH-08" && test.name == "unresolved effect is unknown" {
					if len(result.CoverageDiagnostics) == 0 {
						t.Fatal("UNKNOWN result has no semantic-operation coverage diagnostic")
					}
				} else {
					assertSecurityResultEvidence(t, result)
				}
			}
		})
	}
}

func TestHandlerArchitecturePolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch02 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-02" {
			arch02 = policy
		}
	}
	if arch02.Manifest.ID == "" {
		t.Fatal("ARCH-02 policy is missing")
	}
	for _, test := range []struct {
		name       string
		targetRole string
		want       string
	}{
		{name: "handler calls a use case", targetRole: "use_case", want: evaluator.StatusPass},
		{name: "handler calls a repository directly", targetRole: "repository", want: evaluator.StatusFail},
		{name: "unclassified call target is unknown", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/handler.ts", `function Handle(): void { Target(); }
function Target(): void {}
`)
			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "function", "name": "Handle", "path": "src/handler.ts"}, "values": map[string]string{"role": "handler"}},
			}
			if test.targetRole != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Target", "path": "src/handler.ts"},
					"values":   map[string]string{"role": test.targetRole},
				})
			}
			result := evaluateArchitectureSource(t, arch02, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-02 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestHandlerRequiresUseCaseFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch03 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-03" {
			arch03 = policy
		}
	}
	if arch03.Manifest.ID == "" {
		t.Fatal("ARCH-03 policy is missing")
	}
	for _, test := range []struct {
		name    string
		body    string
		useCase bool
		want    string
	}{
		{name: "handler calls a classified use case", body: "function Handle(): void { UseCase(); }\nfunction UseCase(): void {}", useCase: true, want: evaluator.StatusPass},
		{name: "handler omits a use-case call", body: "function Handle(): void {}\nfunction UseCase(): void {}", useCase: true, want: evaluator.StatusFail},
		{name: "unresolved handler callback is unknown", body: "function Handle(callback: () => void): void { callback(); }", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/handler.ts", test.body)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "src/handler.ts"},
				"values":   map[string]string{"role": "handler"},
			}}
			if test.useCase {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "UseCase", "path": "src/handler.ts"},
					"values":   map[string]string{"role": "use_case"},
				})
			}
			result := evaluateArchitectureSource(t, arch03, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestForbiddenPackagePolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch09 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-09" {
			arch09 = policy
		}
	}
	if arch09.Manifest.ID == "" {
		t.Fatal("ARCH-09 policy is missing")
	}
	for _, test := range []struct {
		name       string
		target     string
		policy     string
		unresolved bool
		want       string
	}{
		{name: "allowed dependency", target: "dependency", policy: "allowed", want: evaluator.StatusPass},
		{name: "forbidden dependency", target: "dependency", policy: "forbidden", want: evaluator.StatusFail},
		{name: "unresolved dependency is unknown", target: "missing", unresolved: true, want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/index.ts", `import "./`+test.target+`";
export function run() {}`)
			declarations := []map[string]any{}
			if !test.unresolved {
				writeReferenceSource(t, root, "src/"+test.target+".ts", "export const value = 1;\n")
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "file", "name": "src/" + test.target + ".ts", "path": "src/" + test.target + ".ts"},
					"values":   map[string]string{"policy": test.policy},
				})
			}
			result := evaluateArchitectureSource(t, arch09, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-09 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.unresolved {
				found := false
				for _, diagnostic := range result.CoverageDiagnostics {
					found = found || diagnostic.Feature == "dependencies"
				}
				if !found {
					t.Fatalf("ARCH-09 UNKNOWN lacks dependency coverage diagnostics: %#v", result)
				}
			} else if test.want == evaluator.StatusFail {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDomainNetworkPolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch04 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-04" {
			arch04 = policy
		}
	}
	if arch04.Manifest.ID == "" {
		t.Fatal("ARCH-04 policy is missing")
	}
	for _, test := range []struct {
		name  string
		layer string
		want  string
	}{
		{name: "domain source performs network communication", layer: "domain", want: evaluator.StatusFail},
		{name: "application source may perform network communication", layer: "application", want: evaluator.StatusPass},
		{name: "unclassified network operation owner is unknown", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/service.ts", `export async function run() { await fetch("https://api.example.test/orders"); }`)
			declarations := []map[string]any{}
			if test.layer != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "file", "name": "src/service.ts", "path": "src/service.ts"},
					"values":   map[string]string{"layer": test.layer},
				})
			}
			result := evaluateArchitectureSource(t, arch04, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-04 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDomainFilePolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch05 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-05" {
			arch05 = policy
		}
	}
	if arch05.Manifest.ID == "" {
		t.Fatal("ARCH-05 policy is missing")
	}
	for _, test := range []struct {
		name  string
		layer string
		want  string
	}{
		{name: "domain source reads a file", layer: "domain", want: evaluator.StatusFail},
		{name: "application source may read a file", layer: "application", want: evaluator.StatusPass},
		{name: "unclassified file operation owner is unknown", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/fs.d.ts", `declare module "node:fs" { export function readFileSync(path: string): string }`)
			writeReferenceSource(t, root, "src/service.ts", `import { readFileSync } from "node:fs";
export function run() { return readFileSync("./config.json"); }`)
			declarations := []map[string]any{}
			if test.layer != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "file", "name": "src/service.ts", "path": "src/service.ts"},
					"values":   map[string]string{"layer": test.layer},
				})
			}
			result := evaluateArchitectureSource(t, arch05, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-05 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSideEffectFreePolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch08 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-08" {
			arch08 = policy
		}
	}
	if arch08.Manifest.ID == "" {
		t.Fatal("ARCH-08 policy is missing")
	}
	for _, test := range []struct {
		name        string
		sideEffects string
		unknownCall bool
		want        string
	}{
		{name: "allowed side-effect package", sideEffects: "allowed", want: evaluator.StatusPass},
		{name: "forbidden side-effect package reads a file", sideEffects: "forbidden", want: evaluator.StatusFail},
		{name: "unclassified external operation keeps coverage unknown", sideEffects: "allowed", unknownCall: true, want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/fs.d.ts", `declare module "node:fs" { export function readFileSync(path: string): string }`)
			body := `import { readFileSync } from "node:fs";
export function run() { return readFileSync("./config.json"); }`
			if test.unknownCall {
				writeReferenceSource(t, root, "node_modules/custom-lib/package.json", `{"types":"index.d.ts"}`)
				writeReferenceSource(t, root, "node_modules/custom-lib/index.d.ts", `export function unknownEffect(): void;`)
				body = `import { readFileSync } from "node:fs";
import { unknownEffect } from "custom-lib";
export function run() { unknownEffect(); return readFileSync("./config.json"); }`
			}
			writeReferenceSource(t, root, "src/service.ts", body)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "file", "name": "src/service.ts", "path": "src/service.ts"},
				"values":   map[string]string{"side_effects": test.sideEffects},
			}}
			result := evaluateArchitectureSource(t, arch08, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-08 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.unknownCall {
				found := false
				for _, diagnostic := range result.CoverageDiagnostics {
					found = found || diagnostic.Feature == "semantic_operations"
				}
				if !found {
					t.Fatalf("ARCH-08 UNKNOWN lacks semantic-operation coverage diagnostics: %#v", result)
				}
			} else if test.want == evaluator.StatusFail {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestInternalPathPolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch07 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-07" {
			arch07 = policy
		}
	}
	if arch07.Manifest.ID == "" {
		t.Fatal("ARCH-07 policy is missing")
	}
	for _, test := range []struct {
		name       string
		sourcePath string
		targetPath string
		importPath string
		want       string
	}{
		{name: "source inside internal boundary is allowed", sourcePath: "src/internal/client.ts", targetPath: "src/internal/secret.ts", importPath: "./secret", want: evaluator.StatusPass},
		{name: "source outside internal boundary is rejected", sourcePath: "other/client.ts", targetPath: "src/internal/secret.ts", importPath: "../src/internal/secret", want: evaluator.StatusFail},
		{name: "unresolved internal dependency is unknown", sourcePath: "other/client.ts", importPath: "../src/internal/missing", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts","other/**/*.ts"]}`)
			writeReferenceSource(t, root, test.sourcePath, `import { secret } from "`+test.importPath+`";
export function run() { return secret; }`)
			if test.targetPath != "" {
				writeReferenceSource(t, root, test.targetPath, "export const secret = 1;\n")
			}
			result := evaluateArchitectureSource(t, arch07, root, nil)
			if result.Status != test.want {
				t.Fatalf("ARCH-07 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAuthorizationPolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatal(err)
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
	tests := []struct {
		name          string
		precedingCall string
		authorization string
		classifyAuth  bool
		want          string
	}{
		{name: "missing authorization", want: evaluator.StatusFail},
		{name: "classified void authorization dominates update", precedingCall: "ensureAllowed();", classifyAuth: true, want: evaluator.StatusPass},
		{name: "awaited authorization dominates update", precedingCall: "await ensureAllowed();", authorization: "async function ensureAllowed(): Promise<void> {}", classifyAuth: true, want: evaluator.StatusPass},
		{name: "conditional authorization can be bypassed", precedingCall: "if (flag) { ensureAllowed(); }", classifyAuth: true, want: evaluator.StatusFail},
		{name: "unclassified preceding call", precedingCall: "ensureAllowed();", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "node_modules/pg/index.d.ts", `export declare function query(sql: string): Promise<unknown>;`)
			authorizationDeclaration := test.authorization
			if authorizationDeclaration == "" {
				authorizationDeclaration = "function ensureAllowed(): void {}"
			}
			writeReferenceSource(t, root, "src/policy.ts", `import { query } from "pg";
`+authorizationDeclaration+` 
export async function updateRecord(flag: boolean): Promise<void> {
  `+test.precedingCall+`
  await query("UPDATE records SET value = 1");
}`)
			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "function", "name": "updateRecord"}, "values": map[string]string{"authorization_required": "true"}},
			}
			if test.classifyAuth {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "ensureAllowed"},
					"values":   map[string]string{"security_role": "authorization"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-02 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestHandlerArchitecturePoliciesFromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	byID := make(map[string]manifest.Policy, len(policies))
	for _, policy := range policies {
		byID[policy.Manifest.ID] = policy
	}

	tests := []struct {
		id         string
		name       string
		body       string
		targetRole string
		want       string
	}{
		{"ARCH-02", "use case call is allowed", "func Handle() { target.Run() }", "use_case", evaluator.StatusPass},
		{"ARCH-02", "repository call is rejected", "func Handle() { target.Run() }", "repository", evaluator.StatusFail},
		{"ARCH-02", "unclassified call target is unknown", "func Handle() { target.Run() }", "", evaluator.StatusUnknown},
		{"ARCH-03", "use case call satisfies handler", "func Handle() { target.Run() }", "use_case", evaluator.StatusPass},
		{"ARCH-03", "handler without use case is rejected", "func Handle() { target.Run() }", "repository", evaluator.StatusFail},
		{"ARCH-03", "unresolved callback is unknown", "func Handle(callback func()) { callback() }", "", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.id+"/"+test.name, func(t *testing.T) {
			policy, ok := byID[test.id]
			if !ok {
				t.Fatalf("policy %s is missing", test.id)
			}
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			handlerSource := "package handler\n"
			if test.name != "unresolved callback is unknown" {
				handlerSource += "import \"example.test/app/internal/target\"\n"
			}
			writeReferenceSource(t, root, "internal/handler/handler.go", handlerSource+test.body+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/handler/handler.go"},
				"values":   map[string]string{"role": "handler"},
			}}
			if test.targetRole != "" {
				writeReferenceSource(t, root, "internal/target/target.go", "package target\nfunc Run() {}\n")
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Run", "path": "internal/target/target.go"},
					"values":   map[string]string{"role": test.targetRole},
				})
			} else if test.name != "unresolved callback is unknown" {
				writeReferenceSource(t, root, "internal/target/target.go", "package target\nfunc Run() {}\n")
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("%s from source = %s, want %s; result: %#v", test.id, result.Status, test.want, result)
			}
		})
	}
}

func TestForbiddenPackagePolicyFromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var arch09 manifest.Policy
	for _, policy := range policies {
		if policy.Manifest.ID == "ARCH-09" {
			arch09 = policy
		}
	}
	if arch09.Manifest.ID == "" {
		t.Fatal("ARCH-09 policy is missing")
	}
	for _, test := range []struct {
		name    string
		mark    bool
		missing bool
		want    string
	}{
		{name: "allowed package", want: evaluator.StatusPass},
		{name: "forbidden package", mark: true, want: evaluator.StatusFail},
		{name: "unresolved import is unknown", missing: true, want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			target := "legacy"
			if test.missing {
				target = "missing"
			} else {
				writeReferenceSource(t, root, "internal/legacy/legacy.go", "package legacy\n")
			}
			writeReferenceSource(t, root, "internal/app/app.go", "package app\nimport _ \"example.test/app/internal/"+target+"\"\n")
			var declarations []map[string]any
			if test.mark {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "package", "name": "example.test/app/internal/legacy"},
					"values":   map[string]string{"policy": "forbidden"},
				})
			}
			result := evaluateArchitectureSource(t, arch09, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-09 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestLayerSideEffectPoliciesFromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	byID := make(map[string]manifest.Policy, len(policies))
	for _, policy := range policies {
		byID[policy.Manifest.ID] = policy
	}
	tests := []struct {
		id             string
		name           string
		source         string
		classification map[string]string
		want           string
	}{
		{"ARCH-04", "domain has no network operation", "func Run() {}", map[string]string{"layer": "domain"}, evaluator.StatusPass},
		{"ARCH-04", "domain performs HTTP request", "import \"net/http\"\nfunc Run() { _, _ = http.Get(\"https://example.test\") }", map[string]string{"layer": "domain"}, evaluator.StatusFail},
		{"ARCH-04", "network owner layer is unknown", "import \"net/http\"\nfunc Run() { _, _ = http.Get(\"https://example.test\") }", nil, evaluator.StatusUnknown},
		{"ARCH-05", "domain has no file operation", "func Run() {}", map[string]string{"layer": "domain"}, evaluator.StatusPass},
		{"ARCH-05", "domain writes a file", "import \"os\"\nfunc Run() { _ = os.WriteFile(\"x\", []byte(\"x\"), 0600) }", map[string]string{"layer": "domain"}, evaluator.StatusFail},
		{"ARCH-05", "file owner layer is unknown", "import \"os\"\nfunc Run() { _ = os.WriteFile(\"x\", []byte(\"x\"), 0600) }", nil, evaluator.StatusUnknown},
		{"ARCH-08", "side effects allowed by classification", "func Run() {}", map[string]string{"side_effects": "allowed"}, evaluator.StatusPass},
		{"ARCH-08", "side effects forbidden by classification", "import \"os\"\nfunc Run() { _ = os.WriteFile(\"x\", []byte(\"x\"), 0600) }", map[string]string{"side_effects": "forbidden"}, evaluator.StatusFail},
		{"ARCH-08", "unclassified external operation is unknown", "import \"context\"\nfunc Run() { _ = context.Background() }", map[string]string{"side_effects": "forbidden"}, evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.id+"/"+test.name, func(t *testing.T) {
			policy, ok := byID[test.id]
			if !ok {
				t.Fatalf("policy %s is missing", test.id)
			}
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/domain/domain.go", "package domain\n"+test.source+"\n")
			var declarations []map[string]any
			if test.classification != nil {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "package", "name": "example.test/app/internal/domain"},
					"values":   test.classification,
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("%s from source = %s, want %s; result: %#v", test.id, result.Status, test.want, result)
			}
		})
	}
}

func TestGoInternalPackagePolicyFromSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "ARCH-07" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("ARCH-07 policy is missing")
	}
	for _, test := range []struct {
		name         string
		sourceDir    string
		importPath   string
		createTarget bool
		want         string
	}{
		{name: "inside internal boundary is allowed", sourceDir: "pkg/one/consumer", importPath: "example.test/app/pkg/one/internal/secret", createTarget: true, want: evaluator.StatusPass},
		{name: "outside internal boundary is rejected", sourceDir: "pkg/two", importPath: "example.test/app/pkg/one/internal/secret", createTarget: true, want: evaluator.StatusFail},
		{name: "unresolved internal dependency is unknown", sourceDir: "pkg/two", importPath: "example.test/app/pkg/one/internal/missing", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, filepath.Join(test.sourceDir, "client.go"), "package client\nimport _ \""+test.importPath+"\"\n")
			if test.createTarget {
				writeReferenceSource(t, root, "pkg/one/internal/secret/secret.go", "package secret\nfunc Read() {}\n")
			}
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("ARCH-07 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestExternalFeatureInterfacePolicyFromSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "ARCH-06" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("ARCH-06 policy is missing")
	}
	for _, test := range []struct {
		name    string
		source  string
		feature string
		want    string
	}{
		{name: "external feature uses interface dispatch", source: "type Gateway interface { Charge() }\ntype adapter struct{}\nfunc (adapter) Charge() {}\nfunc Process(gateway Gateway) { gateway.Charge() }", want: evaluator.StatusPass},
		{name: "external feature uses concrete method", source: "type adapter struct{}\nfunc (adapter) Charge() {}\nfunc Process(gateway adapter) { gateway.Charge() }", feature: "Gateway", want: evaluator.StatusFail},
		{name: "unresolved external feature call is unknown", source: "func Process(callback func()) { callback() }", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/feature/feature.go", "package feature\n"+test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Process", "path": "internal/feature/feature.go"},
				"values":   map[string]string{"required_interface": "Gateway"},
			}}
			if test.feature != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "method", "name": "Charge", "path": "internal/feature/feature.go"},
					"values":   map[string]string{"external_feature": test.feature},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-06 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestExternalFeatureInterfacePolicyFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatal(err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "ARCH-06" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("ARCH-06 policy is missing")
	}
	tests := []struct {
		name      string
		function  string
		classPath string
		want      string
	}{
		{name: "classified interface dispatch is allowed", function: "process", classPath: "src/ports.ts", want: evaluator.StatusPass},
		{name: "concrete feature call bypasses interface", function: "processConcrete", classPath: "src/adapter.ts", want: evaluator.StatusFail},
		{name: "unresolved callback is unknown", function: "processUnknown", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/ports.ts", `export interface Gateway { charge(): void; }`)
			writeReferenceSource(t, root, "src/adapter.ts", `import type { Gateway } from "./ports"; export class Adapter implements Gateway { charge(): void {} }`)
			writeReferenceSource(t, root, "src/process.ts", `import type { Gateway } from "./ports";
import type { Adapter } from "./adapter";
export function process(gateway: Gateway) { gateway.charge(); }
export function processConcrete(gateway: Adapter) { gateway.charge(); }
export function processUnknown(callback: () => void) { callback(); }
`)
			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "function", "name": test.function, "path": "src/process.ts"}, "values": map[string]string{"required_interface": "Gateway"}},
			}
			if test.classPath != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "method", "name": "charge", "path": test.classPath},
					"values":   map[string]string{"external_feature": "Gateway"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("ARCH-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestHandlerArchitecturePoliciesFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}

	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	policies := make(map[string]manifest.Policy, len(loaded))
	for _, policy := range loaded {
		policies[policy.Manifest.ID] = policy
	}

	type sourceFile struct{ path, content string }
	type testCase struct {
		id, name string
		files    []sourceFile
		classify []map[string]any
		want     string
	}
	fileClass := func(path string, values map[string]string) map[string]any {
		return map[string]any{"selector": map[string]string{"kind": "file", "path": path}, "values": values}
	}
	functionClass := func(name, path string, values map[string]string) map[string]any {
		return map[string]any{"selector": map[string]string{"kind": "function", "name": name, "path": path}, "values": values}
	}
	tests := []testCase{
		{"ARCH-02", "use case call passes", []sourceFile{
			{"src/handler.ts", "import { run } from './usecase'; export function handle(): void { run(); }"},
			{"src/usecase.ts", "export function run(): void {}"},
		}, []map[string]any{functionClass("handle", "src/handler.ts", map[string]string{"role": "handler"}), functionClass("run", "src/usecase.ts", map[string]string{"role": "use_case"})}, evaluator.StatusPass},
		{"ARCH-02", "repository call fails", []sourceFile{
			{"src/handler.ts", "import { save } from './repository'; export function handle(): void { save(); }"},
			{"src/repository.ts", "export function save(): void {}"},
		}, []map[string]any{functionClass("handle", "src/handler.ts", map[string]string{"role": "handler"}), functionClass("save", "src/repository.ts", map[string]string{"role": "repository"})}, evaluator.StatusFail},
		{"ARCH-02", "unclassified target is unknown", []sourceFile{
			{"src/handler.ts", "import { run } from './target'; export function handle(): void { run(); }"},
			{"src/target.ts", "export function run(): void {}"},
		}, []map[string]any{functionClass("handle", "src/handler.ts", map[string]string{"role": "handler"})}, evaluator.StatusUnknown},

		{"ARCH-03", "handler calls use case", []sourceFile{
			{"src/handler.ts", "import { run } from './usecase'; export function handle(): void { run(); }"},
			{"src/usecase.ts", "export function run(): void {}"},
		}, []map[string]any{functionClass("handle", "src/handler.ts", map[string]string{"role": "handler"}), functionClass("run", "src/usecase.ts", map[string]string{"role": "use_case"})}, evaluator.StatusPass},
		{"ARCH-03", "handler missing use case fails", []sourceFile{{"src/handler.ts", "export function handle(): void {}"}}, []map[string]any{functionClass("handle", "src/handler.ts", map[string]string{"role": "handler"})}, evaluator.StatusFail},
		{"ARCH-03", "unresolved handler callback is unknown", []sourceFile{{"src/handler.ts", "export function handle(callback: () => void): void { callback(); }"}}, []map[string]any{functionClass("handle", "src/handler.ts", map[string]string{"role": "handler"})}, evaluator.StatusUnknown},

		{"ARCH-04", "domain without network passes", []sourceFile{{"src/domain.ts", "export function calculate(): number { return 1; }"}}, []map[string]any{fileClass("src/domain.ts", map[string]string{"layer": "domain"})}, evaluator.StatusPass},
		{"ARCH-04", "domain fetch fails", []sourceFile{{"src/domain.ts", "export async function load(): Promise<void> { await fetch('https://example.test'); }"}}, []map[string]any{fileClass("src/domain.ts", map[string]string{"layer": "domain"})}, evaluator.StatusFail},
		{"ARCH-04", "unclassified network owner is unknown", []sourceFile{{"src/domain.ts", "export async function load(): Promise<void> { await fetch('https://example.test'); }"}}, nil, evaluator.StatusUnknown},

		{"ARCH-05", "domain without file operation passes", []sourceFile{{"src/domain.ts", "export function calculate(): number { return 1; }"}}, []map[string]any{fileClass("src/domain.ts", map[string]string{"layer": "domain"})}, evaluator.StatusPass},
		{"ARCH-05", "domain file write fails", []sourceFile{
			{"src/node-fs.d.ts", "declare module 'node:fs' { export function writeFileSync(path: string, data: string): void; }"},
			{"src/domain.ts", "import { writeFileSync } from 'node:fs'; export function save(): void { writeFileSync('state.txt', 'value'); }"},
		}, []map[string]any{fileClass("src/domain.ts", map[string]string{"layer": "domain"})}, evaluator.StatusFail},
		{"ARCH-05", "unclassified file owner is unknown", []sourceFile{
			{"src/node-fs.d.ts", "declare module 'node:fs' { export function writeFileSync(path: string, data: string): void; }"},
			{"src/domain.ts", "import { writeFileSync } from 'node:fs'; export function save(): void { writeFileSync('state.txt', 'value'); }"},
		}, nil, evaluator.StatusUnknown},

		{"ARCH-08", "side-effect-free code passes", []sourceFile{{"src/pure.ts", "export function calculate(): number { return 1; }"}}, []map[string]any{fileClass("src/pure.ts", map[string]string{"side_effects": "forbidden"})}, evaluator.StatusPass},
		{"ARCH-08", "side-effect-free code logging fails", []sourceFile{{"src/pure.ts", "export function calculate(): void { console.log('value'); }"}}, []map[string]any{fileClass("src/pure.ts", map[string]string{"side_effects": "forbidden"})}, evaluator.StatusFail},
		{"ARCH-08", "unresolved effect is unknown", []sourceFile{{"src/pure.ts", "import { mystery } from 'unmodeled-library'; export function calculate(): void { mystery(); }"},
			{"node_modules/unmodeled-library/package.json", "{\"types\":\"index.d.ts\"}"},
			{"node_modules/unmodeled-library/index.d.ts", "export declare function mystery(): void;"}}, []map[string]any{fileClass("src/pure.ts", map[string]string{"side_effects": "forbidden"})}, evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.id+"/"+test.name, func(t *testing.T) {
			policy, ok := policies[test.id]
			if !ok {
				t.Fatalf("policy %s is missing", test.id)
			}
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"ESNext\",\"moduleResolution\":\"bundler\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			for _, file := range test.files {
				writeReferenceSource(t, root, file.path, file.content)
			}
			result := evaluateArchitectureSource(t, policy, root, test.classify)
			if result.Status != test.want {
				t.Fatalf("%s from TypeScript source = %s, want %s; result: %#v", test.id, result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestDependencyArchitecturePoliciesFromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "architecture")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	policies := make(map[string]manifest.Policy, len(loaded))
	for _, policy := range loaded {
		policies[policy.Manifest.ID] = policy
	}
	type sourceFile struct{ path, content string }
	type testCase struct {
		id, name string
		files    []sourceFile
		classify []map[string]any
		want     string
	}
	fileClass := func(path string, values map[string]string) map[string]any {
		return map[string]any{"selector": map[string]string{"kind": "file", "path": path}, "values": values}
	}
	tests := []testCase{
		{"ARCH-07", "internal import within package passes", []sourceFile{
			{"src/packageA/consumer.ts", "import { secret } from './internal/secret'; export const value = secret;"},
			{"src/packageA/internal/secret.ts", "export const secret = 'ok';"},
		}, nil, evaluator.StatusPass},
		{"ARCH-07", "cross-package internal import fails", []sourceFile{
			{"src/packageB/consumer.ts", "import { secret } from '../packageA/internal/secret'; export const value = secret;"},
			{"src/packageA/internal/secret.ts", "export const secret = 'ok';"},
		}, nil, evaluator.StatusFail},
		{"ARCH-07", "unresolved internal import is unknown", []sourceFile{
			{"src/packageB/consumer.ts", "import { secret } from '../packageA/internal/missing'; export const value = secret;"},
		}, nil, evaluator.StatusUnknown},
		{"ARCH-09", "permitted dependency passes", []sourceFile{
			{"src/app.ts", "import { run } from './legacy'; export function handle(): void { run(); }"},
			{"src/legacy.ts", "export function run(): void {}"},
		}, nil, evaluator.StatusPass},
		{"ARCH-09", "forbidden dependency fails", []sourceFile{
			{"src/app.ts", "import { run } from './legacy'; export function handle(): void { run(); }"},
			{"src/legacy.ts", "export function run(): void {}"},
		}, []map[string]any{fileClass("src/legacy.ts", map[string]string{"policy": "forbidden"})}, evaluator.StatusFail},
		{"ARCH-09", "unresolved forbidden dependency is unknown", []sourceFile{
			{"src/app.ts", "import { run } from './internal/missing'; export function handle(): void { run(); }"},
		}, []map[string]any{{
			"selector": map[string]string{"kind": "package", "name": "external:./internal/missing"},
			"values":   map[string]string{"policy": "forbidden"},
		}}, evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.id+"/"+test.name, func(t *testing.T) {
			policy, ok := policies[test.id]
			if !ok {
				t.Fatalf("policy %s is missing", test.id)
			}
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"ESNext\",\"moduleResolution\":\"bundler\",\"strict\":true,\"skipLibCheck\":true},\"include\":[\"src/**/*.ts\"]}")
			for _, file := range test.files {
				writeReferenceSource(t, root, file.path, file.content)
			}
			result := evaluateArchitectureSource(t, policy, root, test.classify)
			if result.Status != test.want {
				t.Fatalf("%s from TypeScript source = %s, want %s; result: %#v", test.id, result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func evaluateArchitectureSource(t *testing.T, policy manifest.Policy, root string, declarations []map[string]any) evaluator.Result {
	t.Helper()
	args := []string{"analyze"}
	if len(declarations) > 0 {
		config, err := json.Marshal(map[string]any{"version": "1", "classifications": declarations})
		if err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(root, "classifications.json")
		if err := os.WriteFile(configPath, config, 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--classifications", configPath)
	}
	args = append(args, root)
	var stdout, stderr bytes.Buffer
	if code := cli.Run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("analyze source: exit=%d stderr=%q", code, stderr.String())
	}
	system, err := model.DecodeJSON(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode analyzed System Model: %v", err)
	}
	result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
	if result.Status != evaluator.StatusPass {
		t.Logf("source analysis coverage=%#v diagnostics=%#v", system.Coverage, system.Diagnostics)
	}
	if policy.Manifest.ID == "SEC-05" && result.Status != evaluator.StatusPass {
		t.Logf("SEC-05 model flow debug=%s", sec05ModelFlowDebug(system))
	}
	if result.Status != evaluator.StatusPass {
		findings := append(append([]evaluator.Finding(nil), result.Violations...), result.Unknowns...)
		if len(findings) > 0 {
			assertSecurityResultEvidence(t, result)
		} else if result.Status == evaluator.StatusUnknown && len(result.CoverageDiagnostics) == 0 {
			t.Fatalf("UNKNOWN source result has neither findings nor coverage diagnostics: %#v", result)
		}
	}
	return result
}

func sec05ModelFlowDebug(system model.Model) string {
	type summary struct {
		ClassifiedFunctions []model.Node
		FunctionParameters  []model.Node
		InputFlows          []model.Edge
		Calls               []model.Edge
		DatabaseWrites      []model.Fact
	}
	out := summary{}
	for _, node := range system.Nodes {
		if node.Attributes["codepolicy"]["external_input_required"] != "" || node.Attributes["codepolicy"]["security_role"] == "input_validation" {
			out.ClassifiedFunctions = append(out.ClassifiedFunctions, node)
		}
		if node.Attributes["go"]["value_kind"] == "parameter" || node.Attributes["typescript"]["value_kind"] == "parameter" {
			out.FunctionParameters = append(out.FunctionParameters, node)
		}
	}
	for _, edge := range system.Edges {
		if edge.Kind == "calls" {
			out.Calls = append(out.Calls, edge)
		}
		if edge.Kind == "flows_to" && (edge.Attributes["go"]["data_flow_kind"] != "" || edge.Attributes["typescript"]["data_flow_kind"] != "") {
			out.InputFlows = append(out.InputFlows, edge)
		}
	}
	for _, fact := range system.Facts {
		if fact.Kind == "database.write" {
			out.DatabaseWrites = append(out.DatabaseWrites, fact)
		}
	}
	encoded, _ := json.Marshal(out)
	return string(encoded)
}

func writeReferenceSource(t *testing.T, root, path, content string) {
	t.Helper()
	fullPath := filepath.Join(root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fullPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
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

func operationModel(layer, sideEffects, operation string) model.Model {
	classification := map[string]any{}
	if layer != "" {
		classification["layer"] = layer
	}
	if sideEffects != "" {
		classification["side_effects"] = sideEffects
	}
	nodes := map[string]model.Node{
		"node:package":   {ID: "node:package", Kind: "package", Name: "package", Attributes: map[string]map[string]any{"codepolicy": classification}, EvidenceIDs: []string{}},
		"node:function":  {ID: "node:function", Kind: "function", Name: "Run", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{"evidence:source"}},
		"node:operation": {ID: "node:operation", Kind: "operation", Name: operation, Attributes: map[string]map[string]any{}, EvidenceIDs: []string{"evidence:call"}},
	}
	edges := []model.Edge{
		{ID: "edge:contains-function", Kind: "contains", From: "node:package", To: "node:function", Provenance: "extracted", Certainty: "exact", EvidenceIDs: []string{"evidence:source"}, Attributes: map[string]map[string]any{}},
		{ID: "edge:contains-operation", Kind: "contains", From: "node:function", To: "node:operation", Provenance: "extracted", Certainty: "exact", EvidenceIDs: []string{"evidence:call"}, Attributes: map[string]map[string]any{}},
	}
	facts := []model.Fact{{ID: "fact:operation", Kind: operation, Subject: "node:operation", Related: []string{}, Provenance: "extracted", Certainty: "exact", EvidenceIDs: []string{"evidence:call"}, Attributes: map[string]map[string]any{}}}
	result := referenceModel(nodes, edges, facts)
	result.Coverage = append(result.Coverage, model.Coverage{Feature: "semantic_operations", Scope: "repository", Status: "complete"})
	return result
}

func internalDependencyModel(sourceName, targetName, certainty string) model.Model {
	return referenceModel(
		map[string]model.Node{
			"node:source": {ID: "node:source", Kind: "package", Name: sourceName, Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}},
			"node:target": {ID: "node:target", Kind: "package", Name: targetName, Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}},
		},
		[]model.Edge{{ID: "edge:internal", Kind: "depends_on", From: "node:source", To: "node:target", Provenance: "extracted", Certainty: certainty, EvidenceIDs: []string{"evidence:dependency"}, Attributes: map[string]map[string]any{}}},
		[]model.Fact{},
	)
}

func interfaceCallModel(callKind string, unresolved bool) model.Model {
	caller := model.Node{ID: "node:caller", Kind: "function", Name: "Process", Attributes: map[string]map[string]any{"codepolicy": {"required_interface": "Gateway"}}, EvidenceIDs: []string{"evidence:source"}}
	targetAttributes := map[string]any{}
	if callKind == "direct" {
		targetAttributes["external_feature"] = "Gateway"
	}
	target := model.Node{ID: "node:target", Kind: "method", Name: "Gateway.Charge", Attributes: map[string]map[string]any{"codepolicy": targetAttributes}, EvidenceIDs: []string{"evidence:target"}}
	modelNodes := map[string]model.Node{"node:caller": caller}
	var edges []model.Edge
	if callKind != "" {
		modelNodes["node:target"] = target
		certainty := "exact"
		callAttributes := map[string]any{"call_kind": callKind}
		if callKind == "interface" {
			certainty = "possible"
			callAttributes["interface"] = "Gateway"
		}
		edges = append(edges, model.Edge{ID: "edge:call", Kind: "calls", From: "node:caller", To: "node:target", Provenance: "extracted", Certainty: certainty, EvidenceIDs: []string{"evidence:call"}, Attributes: map[string]map[string]any{"go": callAttributes}})
	}
	facts := []model.Fact{}
	if unresolved {
		facts = append(facts, model.Fact{ID: "fact:unresolved", Kind: "call.unresolved", Subject: "node:caller", Related: []string{}, Provenance: "extracted", Certainty: "unknown", EvidenceIDs: []string{"evidence:call"}, Attributes: map[string]map[string]any{}})
	}
	if edges == nil {
		edges = []model.Edge{}
	}
	result := referenceModel(modelNodes, edges, facts)
	result.Coverage = append(result.Coverage, model.Coverage{Feature: "types", Scope: "repository", Status: "complete"})
	if callKind == "interface" || unresolved {
		for i := range result.Coverage {
			if result.Coverage[i].Feature == "call_graph" {
				result.Coverage[i].Status = "partial"
				result.Coverage[i].ReasonCode = "call_graph_incomplete"
				result.Coverage[i].Reason = "interface dispatch or unresolved calls are not exact"
			}
		}
	}
	return result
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
