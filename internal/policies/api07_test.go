package policies

import (
	"context"
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

const api07Classification = `{"version":"1","classifications":[{"selector":{"kind":"function","name":"restrictedHandler"},"values":{"db_write_forbidden_methods":"GET"}}]}`

func TestAPI07FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-07")
	tests := []struct {
		name, handler, route, want string
	}{
		{name: "read-only operation passes", handler: `func restrictedHandler(writer http.ResponseWriter, _ *http.Request) { _, _ = db.QueryContext(context.Background(), "SELECT id FROM items") }`, want: evaluator.StatusPass},
		{name: "database update from GET fails", handler: `func restrictedHandler(writer http.ResponseWriter, _ *http.Request) { _, _ = db.ExecContext(context.Background(), "UPDATE items SET name = 'x'") }`, want: evaluator.StatusFail},
		{name: "unresolved route remains unknown", handler: `func restrictedHandler(http.ResponseWriter, *http.Request) {}`, route: `pattern := "GET /items"; mux.HandleFunc(pattern, restrictedHandler)`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			writeAPISource(t, root, "classifications.json", api07Classification)
			route := test.route
			if route == "" {
				route = `mux.HandleFunc("GET /items", restrictedHandler)`
			}
			source := `package api
import (
	"context"
	"database/sql"
	"net/http"
)
var db *sql.DB
func Register(mux *http.ServeMux) { ` + route + ` }
` + test.handler + "\n"
			writeAPISource(t, root, "routes.go", source)
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-07 from Go source = %s, want %s; result: %#v; routes: %#v; diagnostics: %#v", result.Status, test.want, result, apiRouteFacts(system), system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI07FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-07")
	tests := []struct {
		name, body, want string
	}{
		{name: "read-only operation passes", body: `void pool.query("SELECT id FROM items");`, want: evaluator.StatusPass},
		{name: "database update from GET fails", body: `void pool.query("UPDATE items SET name = 'x'");`, want: evaluator.StatusFail},
		{name: "unresolved call from GET remains unknown", body: `callback();`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeAPISource(t, root, "classifications.json", api07Classification)
			writeAPISource(t, root, "node_modules/express/index.d.ts", `declare function express(): express.Express;
declare namespace express {
  interface Request {}
  interface Response { end(): void; }
  interface Express {
    get(path: string, handler: (request: Request, response: Response) => void): void;
  }
}
export = express;
`)
			writeAPISource(t, root, "node_modules/pg/index.d.ts", `export class Pool { query(text: string): Promise<unknown>; }
`)
			source := `import express = require("express");
import { Pool } from "pg";
function register(app: express.Express, pool: Pool, callback: () => void) {
  function restrictedHandler(_request: express.Request, response: express.Response) {
    ` + test.body + `
    response.end();
  }
  app.get("/items", restrictedHandler);
}
`
			writeAPISource(t, root, "src/routes.ts", source)
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-07 from TypeScript source = %s, want %s; result: %#v; routes: %#v; diagnostics: %#v", result.Status, test.want, result, apiRouteFacts(system), system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}
