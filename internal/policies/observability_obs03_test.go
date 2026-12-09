package policies

import (
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

func TestOBS03FromGoSource(t *testing.T) {
	policy := loadObservabilityPolicy(t, "OBS-03")
	for _, test := range []struct{ name, source, want string }{
		{"logs the error branch", `package app
import ("errors"; "log")
type Store struct{}
func (s *Store) Save() error { return errors.New("failed") }
func (s *Store) Work() error { if err := s.Save(); err != nil { log.Print(err); return err }; return nil }`, evaluator.StatusPass},
		{"error branch without a log fails", `package app
import "errors"
type Store struct{}
func (s *Store) Save() error { return errors.New("failed") }
func (s *Store) Work() error { if err := s.Save(); err != nil { return err }; return nil }`, evaluator.StatusFail},
		{"unresolved error branch is unknown", `package app
func (s *Store) Work() error { var err error; if err != nil { return err }; return nil }
type Store struct{}`, evaluator.StatusUnknown},
		{"unresolved interface error call is unknown", `package app
import "errors"
type Writer interface { Save() error }
type Store struct{}
func (s *Store) Work(w Writer) error { if err := w.Save(); err != nil { return err }; return nil }
func fail() error { return errors.New("failed") }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/store.go", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "Work", "path": "internal/app/store.go"}, "values": map[string]string{"error_logging_required": "true"}}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(t.Context(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("OBS-03 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-03 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestOBS03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadObservabilityPolicy(t, "OBS-03")
	for _, test := range []struct{ name, source, want string }{
		{"logs in the promise catch callback", `export class Worker { async run():Promise<Response> { return fetch("https://example.test").catch((error:unknown) => { console.error(error); return new Response(); }); } }`, evaluator.StatusPass},
		{"promise catch callback without a log fails", `export class Worker { async run():Promise<Response> { return fetch("https://example.test").catch((_error:unknown) => new Response()); } }`, evaluator.StatusFail},
		{"external error handler is unknown", `declare const handler:(error:unknown) => Response; export class Worker { async run():Promise<Response> { return fetch("https://example.test").catch(handler); } }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/worker.ts", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "run", "path": "src/worker.ts"}, "values": map[string]string{"error_logging_required": "true"}}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("OBS-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-03 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}
