package policies

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/kimata1007/codepolicy/internal/cli"
	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/pkg/model"
)

const api05RequestContract = `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                Name:
                  type: string
      responses:
        "204":
          description: accepted
`

const api05ValidatorClassification = `{"version":"1","classifications":[{"selector":{"kind":"function","name":"ValidateRequest"},"values":{"api_input_validator":"true"}}]}`

func TestAPI05FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-05")
	tests := []struct {
		name    string
		handler string
		want    string
	}{
		{name: "classified validator receives the decoded request", handler: `func health(_ http.ResponseWriter, request *http.Request) {
	var body requestBody
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil { return }
	_ = ValidateRequest(body)
}`, want: evaluator.StatusPass},
		{name: "request body without validator fails", handler: `func health(_ http.ResponseWriter, request *http.Request) {
	var body requestBody
	if err := json.NewDecoder(request.Body).Decode(&body); err != nil { return }
}`, want: evaluator.StatusFail},
		{name: "unsupported decoded body remains unknown", handler: `func health(_ http.ResponseWriter, request *http.Request) {
	var body any
	_ = json.NewDecoder(request.Body).Decode(&body)
}`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			writeAPISource(t, root, "classifications.json", api05ValidatorClassification)
			source := `package api
import (
	"encoding/json"
	"net/http"
)
type requestBody struct { Name string }
func ValidateRequest(requestBody) error { return nil }
func Register(mux *http.ServeMux) { mux.HandleFunc("POST /health", health) }
` + test.handler + "\n"
			writeAPISource(t, root, "routes.go", source)
			writeAPISource(t, root, "openapi.yaml", api05RequestContract)
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-05 from Go source = %s, want %s; result: %#v; routes: %#v; diagnostics: %#v", result.Status, test.want, result, apiRouteFacts(system), system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI05FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-05")
	tests := []struct {
		name  string
		route string
		want  string
	}{
		{name: "classified validator receives the typed request body", route: `app.post("/health", (request: express.Request<unknown, unknown, { Name: string }>, response) => { ValidateRequest(request.body); response.status(204).end(); });`, want: evaluator.StatusPass},
		{name: "typed request body without validator fails", route: `app.post("/health", (request: express.Request<unknown, unknown, { Name: string }>, response) => { response.status(204).end(); });`, want: evaluator.StatusFail},
		{name: "untyped request body remains unknown", route: `app.post("/health", (request: express.Request, response) => { response.status(204).end(); });`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeAPISource(t, root, "classifications.json", api05ValidatorClassification)
			writeAPISource(t, root, "node_modules/express/index.d.ts", `declare function express(): express.Express;
declare namespace express {
  interface Request<P = unknown, ResBody = unknown, ReqBody = any> { body: ReqBody; }
  interface Response { status(code: number): Response; end(): void; }
  interface Express {
    post(path: string, handler: (request: Request, response: Response) => void): void;
  }
}
export = express;
`)
			source := "import express = require(\"express\");\nconst app = express();\nfunction ValidateRequest(value: { Name: string }): void {}\nfunction register() { " + test.route + " }\n"
			writeAPISource(t, root, "src/routes.ts", source)
			writeAPISource(t, root, "openapi.yaml", api05RequestContract)
			system := analyzeAPIWithClassifications(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-05 from TypeScript source = %s, want %s; result: %#v; routes: %#v; diagnostics: %#v", result.Status, test.want, result, apiRouteFacts(system), system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func analyzeAPIWithClassifications(t *testing.T, root string) model.Model {
	t.Helper()
	var stdout, stderr bytes.Buffer
	classificationPath := filepath.Join(root, "classifications.json")
	if code := cli.Run(context.Background(), []string{"analyze", "--classifications", classificationPath, root}, &stdout, &stderr); code != 0 {
		t.Fatalf("analyze classified API source: exit=%d stderr=%q", code, stderr.String())
	}
	system, err := model.DecodeJSON(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode classified System Model: %v", err)
	}
	return system
}
