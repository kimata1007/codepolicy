package policies

import (
	"context"
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

func TestAPI08FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-08")
	tests := []struct {
		name, source, implementation, want string
	}{
		{name: "classified implementation passes", source: `type Store interface { Find(string) string }
type MemoryStore struct{}
func (MemoryStore) Find(key string) string { return key }
`, implementation: `,{"selector":{"kind":"type","name":"MemoryStore"},"values":{"implements_api_interface":"example.test/api.Store"}}`, want: evaluator.StatusPass},
		{name: "missing implementation fails", source: `type Store interface { Find(string) string }
type MemoryStore struct{}
`, want: evaluator.StatusFail},
		{name: "incomplete type analysis remains unknown", source: `type Store interface { Find(string) string }
var unavailable MissingType
`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			classification := `{"version":"1","classifications":[{"selector":{"kind":"interface","name":"Store"},"values":{"api_interface_implementation_required":"true","api_interface_key":"example.test/api.Store"}}` + test.implementation + `]}`
			writeAPISource(t, root, "classifications.json", classification)
			writeAPISource(t, root, "source.go", "package api\n"+test.source)
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-08 from Go source = %s, want %s; result: %#v; diagnostics: %#v", result.Status, test.want, result, system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI08FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-08")
	tests := []struct {
		name, source, implementation, want string
	}{
		{name: "classified implementation passes", source: `interface Store { find(key: string): string }
class MemoryStore implements Store { find(key: string): string { return key; } }
`, implementation: `,{"selector":{"kind":"type","name":"MemoryStore"},"values":{"implements_api_interface":"src.Store"}}`, want: evaluator.StatusPass},
		{name: "missing implementation fails", source: `interface Store { find(key: string): string }
class MemoryStore {}
`, want: evaluator.StatusFail},
		{name: "incomplete type analysis remains unknown", source: `interface Store { find(key: string): string }
let unavailable: MissingType;
`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			classification := `{"version":"1","classifications":[{"selector":{"kind":"interface","name":"Store"},"values":{"api_interface_implementation_required":"true","api_interface_key":"src.Store"}}` + test.implementation + `]}`
			writeAPISource(t, root, "classifications.json", classification)
			writeAPISource(t, root, "src/api.ts", test.source)
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-08 from TypeScript source = %s, want %s; result: %#v; diagnostics: %#v", result.Status, test.want, result, system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}
