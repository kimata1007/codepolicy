package policies

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/cli"
	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
)

const apiHealthContract = `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      operationId: getHealth
      responses:
        "204":
          description: healthy
`

func TestAPI01FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-01")
	tests := []struct {
		name     string
		route    string
		handler  string
		contract string
		want     string
	}{
		{name: "matching route passes", route: "mux.HandleFunc(\"GET /health\", health)", contract: apiHealthContract, want: evaluator.StatusPass},
		{name: "route absent from contract fails", route: "mux.HandleFunc(\"GET /internal\", health)", contract: apiHealthContract, want: evaluator.StatusFail},
		{name: "dynamic route remains unknown", route: "mux.HandleFunc(pattern, health)", contract: apiHealthContract, want: evaluator.StatusUnknown},
		{name: "malformed named contract remains unknown", route: "mux.HandleFunc(\"GET /health\", health)", contract: "openapi: [\\n", want: evaluator.StatusUnknown},
		{
			name:  "request schema matches handler",
			route: "mux.HandleFunc(\"POST /health\", health)",
			handler: `type healthRequest struct { Status string }
func health(_ http.ResponseWriter, request *http.Request) {
	var body healthRequest
	_ = json.NewDecoder(request.Body).Decode(&body)
}`,
			contract: `openapi: 3.0.3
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
                Status:
                  type: string
      responses:
        "204":
          description: healthy
`,
			want: evaluator.StatusPass,
		},
		{
			name:  "request schema mismatch fails",
			route: "mux.HandleFunc(\"POST /health\", health)",
			handler: `type healthRequest struct { Status bool }
func health(_ http.ResponseWriter, request *http.Request) {
	var body healthRequest
	_ = json.NewDecoder(request.Body).Decode(&body)
}`,
			contract: `openapi: 3.0.3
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
                Status:
                  type: string
      responses:
        "204":
          description: healthy
`,
			want: evaluator.StatusFail,
		},
		{
			name:  "response schema matches handler",
			route: "mux.HandleFunc(\"GET /health\", health)",
			handler: `type healthResponse struct { Status string }
func health(writer http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(writer).Encode(healthResponse{})
}`,
			contract: `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: healthy
          content:
            application/json:
              schema:
                type: object
                properties:
                  Status:
                    type: string
                required: [Status]
`,
			want: evaluator.StatusPass,
		},
		{
			name:  "response schema mismatch fails",
			route: "mux.HandleFunc(\"GET /health\", health)",
			handler: `type healthResponse struct { Status bool }
func health(writer http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(writer).Encode(healthResponse{})
}`,
			contract: `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: healthy
          content:
            application/json:
              schema:
                type: object
                properties:
                  Status:
                    type: string
                required: [Status]
`,
			want: evaluator.StatusFail,
		},
		{
			name:  "response array schema matches handler",
			route: "mux.HandleFunc(\"GET /health\", health)",
			handler: `type healthResponse []string
func health(writer http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(writer).Encode(healthResponse{"ok"})
}`,
			contract: `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: healthy
          content:
            application/json:
              schema:
                type: array
                items:
                  type: string
`,
			want: evaluator.StatusPass,
		},
		{
			name:  "declared request schema without decoder remains unknown",
			route: "mux.HandleFunc(\"POST /health\", health)",
			contract: `openapi: 3.0.3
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
                Status:
                  type: string
      responses:
        "204":
          description: healthy
`,
			want: evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			handler := test.handler
			if handler == "" {
				handler = "func health(http.ResponseWriter, *http.Request) {}"
			}
			body := "package api\nimport (\n\t\"encoding/json\"\n\t\"net/http\"\n)\nfunc Register(mux *http.ServeMux, pattern string) { " + test.route + " }\n" + handler + "\n"
			writeAPISource(t, root, "routes.go", body)
			writeAPISource(t, root, "openapi.yaml", test.contract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-01 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI01FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-01")
	tests := []struct {
		name     string
		route    string
		contract string
		want     string
	}{
		{name: "matching route passes", route: "app.get(\"/health\", (_request, response) => { response.status(204).end(); });", contract: apiHealthContract, want: evaluator.StatusPass},
		{name: "route absent from contract fails", route: "app.get(\"/internal\", (_request, response) => { response.status(204).end(); });", contract: apiHealthContract, want: evaluator.StatusFail},
		{
			name:  "request schema matches handler",
			route: `app.post("/health", (request: express.Request<unknown, unknown, { Status: string }>, response) => { response.status(204).end(); });`,
			contract: `openapi: 3.0.3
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
                Status:
                  type: string
              required: [Status]
      responses:
        "204":
          description: healthy
`,
			want: evaluator.StatusPass,
		},
		{
			name:  "request schema mismatch fails",
			route: `app.post("/health", (request: express.Request<unknown, unknown, { Status: boolean }>, response) => { response.status(204).end(); });`,
			contract: `openapi: 3.0.3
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
                Status:
                  type: string
              required: [Status]
      responses:
        "204":
          description: healthy
`,
			want: evaluator.StatusFail,
		},
		{
			name:  "response schema matches handler",
			route: `app.get("/health", (_request, response) => { response.json({ Status: "ok" }); });`,
			contract: `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: healthy
          content:
            application/json:
              schema:
                type: object
                properties:
                  Status:
                    type: string
                required: [Status]
`,
			want: evaluator.StatusPass,
		},
		{
			name:  "response schema mismatch fails",
			route: `app.get("/health", (_request, response) => { response.json({ Status: false }); });`,
			contract: `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: healthy
          content:
            application/json:
              schema:
                type: object
                properties:
                  Status:
                    type: string
                required: [Status]
`,
			want: evaluator.StatusFail,
		},
		{name: "dynamic route remains unknown", route: "const routePath = getRoutePath(); app.get(routePath, (_request, response) => { response.status(204).end(); });", contract: apiHealthContract, want: evaluator.StatusUnknown},
		{
			name:  "response array schema matches handler",
			route: `app.get("/health", (_request, response) => { response.json(["ok"]); });`,
			contract: `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: healthy
          content:
            application/json:
              schema:
                type: array
                items:
                  type: string
`,
			want: evaluator.StatusPass,
		},
		{
			name:  "declared response schema remains unknown",
			route: "app.get(\"/health\", (_request, response) => { response.status(204).end(); });",
			contract: `openapi: 3.0.3
info:
  title: Health API
  version: 1.0.0
paths:
  /health:
    get:
      responses:
        "200":
          description: healthy
          content:
            application/json:
              schema:
                type: object
                properties:
                  status:
                    type: string
`,
			want: evaluator.StatusUnknown,
		},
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
    post(path: string, handler: (request: Request, response: Response) => void): void;
  }
}
export = express;
`)
			writeAPISource(t, root, "src/routes.ts", "import express = require(\"express\");\nconst app = express();\nfunction getRoutePath(): string { return \"/health\"; }\nfunction register() { "+test.route+" }\n")
			writeAPISource(t, root, "openapi.yaml", test.contract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-01 from TypeScript source = %s, want %s; result: %#v; source routes: %#v; diagnostics: %#v", result.Status, test.want, result, apiRouteFacts(system), system.Diagnostics)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func loadAPIReferencePolicy(t *testing.T, id string) manifest.Policy {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "api")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	for _, policy := range policies {
		if policy.Manifest.ID == id {
			return policy
		}
	}
	t.Fatalf("%s policy is missing", id)
	return manifest.Policy{}
}

func analyzeAPISource(t *testing.T, root string) model.Model {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := cli.Run(context.Background(), []string{"analyze", root}, &stdout, &stderr); code != 0 {
		t.Fatalf("analyze source: exit=%d stderr=%q", code, stderr.String())
	}
	system, err := model.DecodeJSON(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode analyzed System Model: %v", err)
	}
	return system
}

func writeAPISource(t *testing.T, root, relativePath, content string) {
	t.Helper()
	path := filepath.Join(root, relativePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func apiRouteFacts(system model.Model) []model.Fact {
	var routes []model.Fact
	for _, fact := range system.Facts {
		if fact.Kind == "api.route" {
			routes = append(routes, fact)
		}
	}
	return routes
}
