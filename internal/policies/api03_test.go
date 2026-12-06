package policies

import (
	"context"
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

func TestAPI03FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-03")
	tests := []struct {
		name     string
		handler  string
		media    string
		schema   string
		want     string
	}{
		{name: "JSON response matches contract", handler: `func health(writer http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(writer).Encode(healthResponse{Status: "ok"}) }`, media: "application/json", schema: `type: object
properties:
  Status:
    type: string
required: [Status]`, want: evaluator.StatusPass},
		{name: "JSON response violates text contract", handler: `func health(writer http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(writer).Encode(healthResponse{Status: "ok"}) }`, media: "text/plain", schema: `type: string`, want: evaluator.StatusFail},
		{name: "unclassified response remains unknown", handler: `func health(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write([]byte("ok")) }`, media: "application/json", schema: `type: object
properties:
  Status:
    type: string`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			handler := `type healthResponse struct { Status string }
` + test.handler
			body := "package api\nimport (\n\t\"encoding/json\"\n\t\"net/http\"\n)\nfunc Register(mux *http.ServeMux) { mux.HandleFunc(\"GET /health\", health) }\n" + handler + "\n"
			contract := `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: response
          content:
            ` + test.media + `:
              schema:
`
			for _, line := range api03SplitLines(test.schema) {
				contract += "                " + line + "\n"
			}
			writeAPISource(t, root, "routes.go", body)
			writeAPISource(t, root, "openapi.yaml", contract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-03 from Go source = %s, want %s; result: %#v; route facts: %#v", result.Status, test.want, result, apiRouteFacts(system))
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-03")
	tests := []struct {
		name    string
		route   string
		media   string
		schema  string
		want    string
	}{
		{name: "JSON response matches contract", route: `app.get("/health", (_request, response) => { response.json({ Status: "ok" }); });`, media: "application/json", schema: `type: object
properties:
  Status:
    type: string
required: [Status]`, want: evaluator.StatusPass},
		{name: "JSON response violates text contract", route: `app.get("/health", (_request, response) => { response.json({ Status: "ok" }); });`, media: "text/plain", schema: `type: string`, want: evaluator.StatusFail},
		{name: "unclassified response remains unknown", route: `app.get("/health", (_request, response) => { response.status(200).end(); });`, media: "application/json", schema: `type: object
properties:
  Status:
    type: string`, want: evaluator.StatusUnknown},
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
			writeAPISource(t, root, "src/routes.ts", "import express = require(\"express\");\nconst app = express();\nfunction register() { " + test.route + " }\n")
			contract := `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: response
          content:
            ` + test.media + `:
              schema:
`
			for _, line := range api03SplitLines(test.schema) {
				contract += "                " + line + "\n"
			}
			writeAPISource(t, root, "openapi.yaml", contract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-03 from TypeScript source = %s, want %s; result: %#v; route facts: %#v; diagnostics: %#v", result.Status, test.want, result, apiRouteFacts(system), system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func api03SplitLines(value string) []string {
	var lines []string
	start := 0
	for index := 0; index <= len(value); index++ {
		if index == len(value) || value[index] == '\n' {
			lines = append(lines, value[start:index])
			start = index + 1
		}
	}
	return lines
}
