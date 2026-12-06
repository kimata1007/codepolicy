package policies

import (
	"context"
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

const api06DeprecatedClassification = `{"version":"1","classifications":[{"selector":{"kind":"function","name":"LegacyAPI"},"values":{"deprecated_api":"true"}}]}`

func TestAPI06FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-06")
	tests := []struct {
		name   string
		caller string
		want   string
	}{
		{name: "current API passes", caller: "func handler() { CurrentAPI() }", want: evaluator.StatusPass},
		{name: "deprecated API call fails", caller: "func handler() { LegacyAPI() }", want: evaluator.StatusFail},
		{name: "dynamic call remains unknown", caller: "func handler() { var operation func(); operation() }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			writeAPISource(t, root, "classifications.json", api06DeprecatedClassification)
			writeAPISource(t, root, "source.go", "package api\nfunc LegacyAPI() {}\nfunc CurrentAPI() {}\n"+test.caller+"\n")
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-06 from Go source = %s, want %s; result: %#v; diagnostics: %#v", result.Status, test.want, result, system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-06")
	tests := []struct {
		name   string
		caller string
		want   string
	}{
		{name: "current API passes", caller: "function handler() { CurrentAPI(); }", want: evaluator.StatusPass},
		{name: "deprecated API call fails", caller: "function handler() { LegacyAPI(); }", want: evaluator.StatusFail},
		{name: "dynamic call remains unknown", caller: "function handler(operation: () => void) { operation(); }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeAPISource(t, root, "classifications.json", api06DeprecatedClassification)
			writeAPISource(t, root, "src/api.ts", "function LegacyAPI(): void {}\nfunction CurrentAPI(): void {}\n"+test.caller+"\n")
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-06 from TypeScript source = %s, want %s; result: %#v; diagnostics: %#v", result.Status, test.want, result, system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}
