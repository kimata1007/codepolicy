package policies

import (
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

func TestOBS01FromGoSource(t *testing.T) {
	policy := loadObservabilityPolicy(t, "OBS-01")
	for _, test := range []struct{ name, source, want string }{
		{"successful audit guards sensitive read", `package app
import ("errors"; "os")
type Store struct{}
func (s *Store) Audit() error { if s == nil { return errors.New("missing store") }; return nil }
func (s *Store) ReadSecret(path string) ([]byte, error) { if err := s.Audit(); err != nil { return nil, err }; return os.ReadFile(path) }`, evaluator.StatusPass},
		{"sensitive read without audit fails", `package app
import "os"
type Store struct{}
func (s *Store) Audit() error { return nil }
func (s *Store) ReadSecret(path string) ([]byte, error) { return os.ReadFile(path) }`, evaluator.StatusFail},
		{"unrecognized audit result is unknown", `package app
import "os"
type Store struct{}
func (s *Store) Audit() bool { return true }
func (s *Store) ReadSecret(path string) ([]byte, error) { if !s.Audit() { return nil, nil }; return os.ReadFile(path) }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/store.go", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "ReadSecret", "path": "internal/app/store.go"}, "values": map[string]string{"sensitive_data_access": "true", "audit_methods": "Audit"}}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("OBS-01 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-01 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestOBS01FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadObservabilityPolicy(t, "OBS-01")
	for _, test := range []struct{ name, source, want string }{
		{"successful audit guards sensitive read", `import { readFileSync } from "node:fs"; export class Store { private audit():boolean { return true; } readSecret(path:string):string { if (!this.audit()) return ""; return readFileSync(path,"utf8"); } }`, evaluator.StatusPass},
		{"sensitive read without audit fails", `import { readFileSync } from "node:fs"; export class Store { private audit():boolean { return true; } readSecret(path:string):string { return readFileSync(path,"utf8"); } }`, evaluator.StatusFail},
		{"unrecognized audit guard is unknown", `import { readFileSync } from "node:fs"; export class Store { private audit():boolean { return true; } readSecret(path:string):string { this.audit(); return readFileSync(path,"utf8"); } }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/node.d.ts", `declare module "node:fs" { export function readFileSync(path:string, encoding:string):string; }`)
			writeReferenceSource(t, root, "src/store.ts", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "readSecret", "path": "src/store.ts"}, "values": map[string]string{"sensitive_data_access": "true", "audit_methods": "audit"}}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("OBS-01 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-01 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}
