package policies

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

func TestCOM08FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "communication")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatal(err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "COM-08" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("COM-08 policy is missing")
	}
	if _, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Capabilities(ast.CapabilitiesForThisVersion()),
	).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile COM-08 policy: %v", err)
	}

	for _, test := range []struct {
		name        string
		source      string
		classifyDst string
		want        string
	}{
		{name: "no outbound request passes", source: "package sender\nfunc Send() {}", want: evaluator.StatusPass},
		{name: "external request fails", source: "package sender\nimport \"net/http\"\nfunc Send() { _, _ = http.Get(\"https://api.example.test\") }", classifyDst: "external", want: evaluator.StatusFail},
		{name: "unclassified request is unknown", source: "package sender\nimport \"net/http\"\nfunc Send() { _, _ = http.Get(\"https://api.example.test\") }", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/sender/sender.go", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Send", "path": "internal/sender/sender.go"},
				"values":   map[string]string{"external_communication_forbidden": "true"},
			}}
			if test.classifyDst != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "internal/sender/sender.go"},
					"values":   map[string]string{"destination_type": test.classifyDst},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-08 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM08FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "communication")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatal(err)
	}
	var policy manifest.Policy
	for _, candidate := range loaded {
		if candidate.Manifest.ID == "COM-08" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("COM-08 policy is missing")
	}
	for _, test := range []struct {
		name        string
		source      string
		classifyDst string
		want        string
	}{
		{name: "no outbound request passes", source: "export function Send() {}", want: evaluator.StatusPass},
		{name: "external request fails", source: "export async function Send() { await fetch('https://api.example.test'); }", classifyDst: "external", want: evaluator.StatusFail},
		{name: "unclassified request is unknown", source: "export async function Send() { await fetch('https://api.example.test'); }", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/sender.ts", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Send", "path": "src/sender.ts"},
				"values":   map[string]string{"external_communication_forbidden": "true"},
			}}
			if test.classifyDst != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "src/sender.ts"},
					"values":   map[string]string{"destination_type": test.classifyDst},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-08 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM01AndCOM02FromGoSource(t *testing.T) {
	tests := []struct {
		id, name, destinations, destination, want string
	}{
		{"COM-01", "allowed component", "billing", "inventory", evaluator.StatusPass},
		{"COM-01", "forbidden component", "billing", "billing", evaluator.StatusFail},
		{"COM-01", "unclassified destination", "billing", "", evaluator.StatusUnknown},
		{"COM-02", "allowed component", "billing,inventory", "billing", evaluator.StatusPass},
		{"COM-02", "outside allowlist", "billing,inventory", "shipping", evaluator.StatusFail},
		{"COM-02", "unclassified destination", "billing,inventory", "", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.id+"/"+test.name, func(t *testing.T) {
			policy := loadCommunicationPolicy(t, test.id)
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/sender/sender.go", "package sender\nimport \"net/http\"\nfunc Send() { _, _ = http.Get(\"https://api.example.test\") }\n")
			classification := map[string]string{"communication_governed": "true"}
			if test.id == "COM-01" {
				classification["forbidden_destinations"] = test.destinations
			} else {
				classification["allowed_destinations"] = test.destinations
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Send", "path": "internal/sender/sender.go"}, "values": classification}}
			if test.destination != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "internal/sender/sender.go"}, "values": map[string]string{"destination_component": test.destination}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("%s from Go source = %s, want %s; result: %#v", test.id, result.Status, test.want, result)
			}
		})
	}
}

func TestCOM03FromGoSource(t *testing.T) {
	for _, test := range []struct {
		name, destination, want string
	}{
		{"required gateway", "gateway", evaluator.StatusPass},
		{"bypassed gateway", "inventory", evaluator.StatusFail},
		{"unclassified destination", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := loadCommunicationPolicy(t, "COM-03")
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/sender/sender.go", "package sender\nimport \"net/http\"\nfunc Send() { _, _ = http.Get(\"https://api.example.test\") }\n")
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Send", "path": "internal/sender/sender.go"}, "values": map[string]string{"communication_governed": "true", "required_gateway": "gateway"}}}
			if test.destination != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "internal/sender/sender.go"}, "values": map[string]string{"destination_component": test.destination}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-03 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM01AndCOM02FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	tests := []struct {
		id, name, destinations, destination, want string
	}{
		{"COM-01", "allowed component", "billing", "inventory", evaluator.StatusPass},
		{"COM-01", "forbidden component", "billing", "billing", evaluator.StatusFail},
		{"COM-01", "unclassified destination", "billing", "", evaluator.StatusUnknown},
		{"COM-02", "allowed component", "billing,inventory", "billing", evaluator.StatusPass},
		{"COM-02", "outside allowlist", "billing,inventory", "shipping", evaluator.StatusFail},
		{"COM-02", "unclassified destination", "billing,inventory", "", evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.id+"/"+test.name, func(t *testing.T) {
			policy := loadCommunicationPolicy(t, test.id)
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/sender.ts", "export async function Send() { await fetch('https://api.example.test'); }")
			classification := map[string]string{"communication_governed": "true"}
			if test.id == "COM-01" {
				classification["forbidden_destinations"] = test.destinations
			} else {
				classification["allowed_destinations"] = test.destinations
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Send", "path": "src/sender.ts"}, "values": classification}}
			if test.destination != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "src/sender.ts"}, "values": map[string]string{"destination_component": test.destination}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("%s from TypeScript source = %s, want %s; result: %#v", test.id, result.Status, test.want, result)
			}
		})
	}
}

func TestCOM03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	for _, test := range []struct {
		name, destination, want string
	}{
		{"required gateway", "gateway", evaluator.StatusPass},
		{"bypassed gateway", "inventory", evaluator.StatusFail},
		{"unclassified destination", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := loadCommunicationPolicy(t, "COM-03")
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/sender.ts", "export async function Send() { await fetch('https://api.example.test'); }")
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Send", "path": "src/sender.ts"}, "values": map[string]string{"communication_governed": "true", "required_gateway": "gateway"}}}
			if test.destination != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "src/sender.ts"}, "values": map[string]string{"destination_component": test.destination}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM04FromGoSource(t *testing.T) {
	policy := loadCommunicationPolicy(t, "COM-04")
	for _, test := range []struct {
		name, source, want string
		classifyB          bool
	}{
		{name: "acyclic component dependency", source: "package app\nfunc A() { B() }\nfunc B() {}", want: evaluator.StatusPass, classifyB: true},
		{name: "component dependency cycle", source: "package app\nfunc A() { B() }\nfunc B() { A() }", want: evaluator.StatusFail, classifyB: true},
		{name: "unclassified component", source: "package app\nfunc A() { B() }\nfunc B() { A() }", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", test.source)
			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "function", "name": "A", "path": "internal/app/app.go"}, "values": map[string]string{"component": "billing"}},
			}
			if test.classifyB {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "function", "name": "B", "path": "internal/app/app.go"}, "values": map[string]string{"component": "inventory"}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-04 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM04FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadCommunicationPolicy(t, "COM-04")
	for _, test := range []struct {
		name, source, want string
		classifyB          bool
	}{
		{name: "acyclic component dependency", source: "export function A() { B(); }\nexport function B() {}", want: evaluator.StatusPass, classifyB: true},
		{name: "component dependency cycle", source: "export function A() { B(); }\nexport function B() { A(); }", want: evaluator.StatusFail, classifyB: true},
		{name: "unclassified component", source: "export function A() { B(); }\nexport function B() { A(); }", want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/components.ts", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "A", "path": "src/components.ts"}, "values": map[string]string{"component": "billing"}}}
			if test.classifyB {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "function", "name": "B", "path": "src/components.ts"}, "values": map[string]string{"component": "inventory"}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-04 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM05FromGoSource(t *testing.T) {
	policy := loadCommunicationPolicy(t, "COM-05")
	for _, test := range []struct {
		name, destination, want string
	}{
		{"allowed indirect destination", "shipping", evaluator.StatusPass},
		{"forbidden indirect destination", "inventory", evaluator.StatusFail},
		{"unclassified indirect destination", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", "package app\nimport \"net/http\"\nfunc Handle() { Send() }\nfunc Send() { _, _ = http.Get(\"https://service.example.test\") }")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/app/app.go"},
				"values":   map[string]string{"communication_governed": "true", "forbidden_destinations": "inventory"},
			}}
			if test.destination != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "internal/app/app.go"},
					"values":   map[string]string{"destination_component": test.destination},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-05 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM05FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadCommunicationPolicy(t, "COM-05")
	for _, test := range []struct {
		name, destination, want string
	}{
		{"allowed indirect destination", "shipping", evaluator.StatusPass},
		{"forbidden indirect destination", "inventory", evaluator.StatusFail},
		{"unclassified indirect destination", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/app.ts", "export async function Handle() { await Send(); }\nasync function Send() { await fetch('https://service.example.test'); }")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "src/app.ts"},
				"values":   map[string]string{"communication_governed": "true", "forbidden_destinations": "inventory"},
			}}
			if test.destination != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "operation", "name": "network.request", "path": "src/app.ts"},
					"values":   map[string]string{"destination_component": test.destination},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-05 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM06FromGoSource(t *testing.T) {
	policy := loadCommunicationPolicy(t, "COM-06")
	for _, test := range []struct {
		name, client, want string
	}{
		{"designated client", "payments", evaluator.StatusPass},
		{"different client", "legacy", evaluator.StatusFail},
		{"unclassified client", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", "package app\nimport \"net/http\"\nfunc Handle() { Send() }\nfunc Send() { _, _ = http.Get(\"https://service.example.test\") }")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/app/app.go"},
				"values":   map[string]string{"required_external_client": "payments"},
			}}
			if test.client != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Send", "path": "internal/app/app.go"},
					"values":   map[string]string{"external_client": test.client},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-06 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadCommunicationPolicy(t, "COM-06")
	for _, test := range []struct {
		name, client, want string
	}{
		{"designated client", "payments", evaluator.StatusPass},
		{"different client", "legacy", evaluator.StatusFail},
		{"unclassified client", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/app.ts", "export async function Handle() { await Send(); }\nasync function Send() { await fetch('https://service.example.test'); }")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "src/app.ts"},
				"values":   map[string]string{"required_external_client": "payments"},
			}}
			if test.client != "" {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Send", "path": "src/app.ts"},
					"values":   map[string]string{"external_client": test.client},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM07FromGoSource(t *testing.T) {
	policy := loadCommunicationPolicy(t, "COM-07")
	for _, test := range []struct {
		name, api, want string
	}{
		{"declared API", "inventory.read", evaluator.StatusPass},
		{"different API", "inventory.internal", evaluator.StatusFail},
		{"unclassified API", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", "package app\nfunc A() { B() }\nfunc B() {}")
			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "function", "name": "A", "path": "internal/app/app.go"}, "values": map[string]string{"component": "billing", "allowed_component_apis": "inventory.read"}},
				{"selector": map[string]string{"kind": "function", "name": "B", "path": "internal/app/app.go"}, "values": map[string]string{"component": "inventory"}},
			}
			if test.api != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "function", "name": "B", "path": "internal/app/app.go"}, "values": map[string]string{"component_api": test.api}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-07 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestCOM07FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadCommunicationPolicy(t, "COM-07")
	for _, test := range []struct {
		name, api, want string
	}{
		{"declared API", "inventory.read", evaluator.StatusPass},
		{"different API", "inventory.internal", evaluator.StatusFail},
		{"unclassified API", "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"commonjs","moduleResolution":"node","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/components.ts", "export function A() { B(); }\nexport function B() {}")
			declarations := []map[string]any{
				{"selector": map[string]string{"kind": "function", "name": "A", "path": "src/components.ts"}, "values": map[string]string{"component": "billing", "allowed_component_apis": "inventory.read"}},
				{"selector": map[string]string{"kind": "function", "name": "B", "path": "src/components.ts"}, "values": map[string]string{"component": "inventory"}},
			}
			if test.api != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "function", "name": "B", "path": "src/components.ts"}, "values": map[string]string{"component_api": test.api}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("COM-07 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func loadCommunicationPolicy(t *testing.T, id string) manifest.Policy {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "communication")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range loaded {
		if policy.Manifest.ID == id {
			if _, err := rego.New(
				rego.Query(policy.Manifest.Query),
				rego.Module(policy.Path, policy.Module),
				rego.Capabilities(ast.CapabilitiesForThisVersion()),
			).PrepareForEval(context.Background()); err != nil {
				t.Fatalf("compile %s policy: %v", id, err)
			}
			return policy
		}
	}
	t.Fatalf("%s policy is missing", id)
	return manifest.Policy{}
}
