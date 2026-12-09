package policies

import (
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

func TestOBS02FromGoSource(t *testing.T) {
	policy := loadObservabilityPolicy(t, "OBS-02")
	for _, test := range []struct {
		name, source, want string
	}{
		{"successful audit guards administrator update", `package app
import "errors"
type Admin struct { enabled bool }
func (a *Admin) Audit() error { if a == nil { return errors.New("missing admin") }; return nil }
func (a *Admin) Enable() error { if err := a.Audit(); err != nil { return err }; a.enabled = true; return nil }`, evaluator.StatusPass},
		{"administrator update without audit fails", `package app
type Admin struct { enabled bool }
func (a *Admin) Enable() error { a.enabled = true; return nil }`, evaluator.StatusFail},
		{"boolean audit success is unknown", `package app
type Admin struct { enabled bool }
func (a *Admin) Audit() bool { return true }
func (a *Admin) Enable() error { if !a.Audit() { return nil }; a.enabled = true; return nil }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/admin.go", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "Enable", "path": "internal/app/admin.go"}, "values": map[string]string{"admin_operation": "true", "audit_methods": "Audit"}}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("OBS-02 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-02 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestOBS02FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadObservabilityPolicy(t, "OBS-02")
	for _, test := range []struct {
		name, source, want string
	}{
		{"successful audit guards administrator update", `export class Admin { private enabled=false; private audit():boolean { return true; } enable():boolean { if (!this.audit()) return false; this.enabled=true; return true; } }`, evaluator.StatusPass},
		{"administrator update without audit fails", `export class Admin { private enabled=false; enable():boolean { this.enabled=true; return true; } }`, evaluator.StatusFail},
		{"audit call without recognized guard is unknown", `export class Admin { private enabled=false; private audit():boolean { return true; } enable():boolean { this.audit(); this.enabled=true; return true; } }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/admin.ts", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "enable", "path": "src/admin.ts"}, "values": map[string]string{"admin_operation": "true", "audit_methods": "audit"}}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("OBS-02 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-02 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}
