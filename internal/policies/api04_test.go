package policies

import (
	"context"
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

func TestAPI04FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-04")
	tests := []struct {
		name    string
		handler string
		media   string
		want    string
	}{
		{name: "HTTP error matches declared format", handler: `func health(writer http.ResponseWriter, _ *http.Request) { http.Error(writer, "bad request", http.StatusBadRequest) }`, media: "text/plain", want: evaluator.StatusPass},
		{name: "HTTP error violates declared format", handler: `func health(writer http.ResponseWriter, _ *http.Request) { http.Error(writer, "bad request", http.StatusBadRequest) }`, media: "application/json", want: evaluator.StatusFail},
		{name: "unclassified error path remains unknown", handler: `func health(http.ResponseWriter, *http.Request) {}`, media: "text/plain", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			body := "package api\nimport \"net/http\"\nfunc Register(mux *http.ServeMux) { mux.HandleFunc(\"GET /health\", health) }\n" + test.handler + "\n"
			contract := `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "400":
          description: bad request
          content:
            ` + test.media + `:
              schema:
                type: string
`
			writeAPISource(t, root, "routes.go", body)
			writeAPISource(t, root, "openapi.yaml", contract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-04 from Go source = %s, want %s; result: %#v; route facts: %#v", result.Status, test.want, result, apiRouteFacts(system))
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI04FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-04")
	tests := []struct {
		name  string
		route string
		media string
		want  string
	}{
		{name: "JSON error matches declared format", route: `app.get("/health", (_request, response) => { response.status(400).json({ error: "bad request" }); });`, media: "application/json", want: evaluator.StatusPass},
		{name: "JSON error violates declared format", route: `app.get("/health", (_request, response) => { response.status(400).json({ error: "bad request" }); });`, media: "text/plain", want: evaluator.StatusFail},
		{name: "unclassified error path remains unknown", route: `app.get("/health", (_request, response) => { response.status(200).end(); });`, media: "application/json", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeAPISource(t, root, "node_modules/express/index.d.ts", `declare function express(): express.Express;
declare namespace express {
  interface Request<P = unknown, ResBody = unknown, ReqBody = any> { body: ReqBody; }
  interface Response { status(code: number): Response; end(): void; json<T>(body: T): Response; }
  interface Express {
    get(path: string, handler: (request: Request, response: Response) => void): void;
  }
}
export = express;
`)
			writeAPISource(t, root, "src/routes.ts", "import express = require(\"express\");\nconst app = express();\nfunction register() { "+test.route+" }\n")
			contract := `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "400":
          description: bad request
          content:
            ` + test.media + `:
              schema:
                type: object
                properties:
                  error:
                    type: string
                required: [error]
`
			writeAPISource(t, root, "openapi.yaml", contract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-04 from TypeScript source = %s, want %s; result: %#v; route facts: %#v; diagnostics: %#v", result.Status, test.want, result, apiRouteFacts(system), system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}
