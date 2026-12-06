package policies

import (
	"context"
	"os/exec"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/internal/model"
	"github.com/kimata1007/codepolicy/internal/cli"
)

func TestAPI02FromGoSource(t *testing.T) {
	policy := loadAPIReferencePolicy(t, "API-02")
	tests := []struct {
		name string
		route string
		want string
	}{
		{name: "declared route passes", route: "mux.HandleFunc(\"GET /health\", health)", want: evaluator.StatusPass},
		{name: "undeclared route fails", route: "mux.HandleFunc(\"GET /internal\", health)", want: evaluator.StatusFail},
		{name: "dynamic route is unknown", route: "mux.HandleFunc(pattern, health)", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "go.mod", "module example.test/api\n\ngo 1.23\n")
			source := "package api\nimport \"net/http\"\nfunc Register(mux *http.ServeMux, pattern string) { " + test.route + " }\nfunc health(http.ResponseWriter, *http.Request) {}\n"
			writeAPISource(t, root, "routes.go", source)
			writeAPISource(t, root, "openapi.yaml", apiHealthContract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-02 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestAPI02FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadAPIReferencePolicy(t, "API-02")
	tests := []struct {
		name string
		route string
		want string
	}{
		{name: "declared route passes", route: "app.get(\"/health\", (_request, response) => { response.status(204).end(); });", want: evaluator.StatusPass},
		{name: "undeclared route fails", route: "app.get(\"/internal\", (_request, response) => { response.status(204).end(); });", want: evaluator.StatusFail},
		{name: "dynamic route is unknown", route: "const routePath = getRoutePath(); app.get(routePath, (_request, response) => { response.status(204).end(); });", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeAPISource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeAPISource(t, root, "node_modules/express/index.d.ts", `declare function express(): express.Express;
declare namespace express {
  interface Request {}
  interface Response { status(code: number): Response; end(): void; }
  interface Express { get(path: string, handler: (request: Request, response: Response) => void): void; }
}
export = express;
`)
			source := "import express = require(\"express\");\nconst app = express();\nfunction getRoutePath(): string { return \"/health\"; }\nfunction register() { " + test.route + " }\n"
			writeAPISource(t, root, "src/routes.ts", source)
			writeAPISource(t, root, "openapi.yaml", apiHealthContract)
			system := analyzeAPISource(t, root)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("API-02 from TypeScript source = %s, want %s; result: %#v; source routes: %#v", result.Status, test.want, result, apiRouteFacts(system))
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}
