package policies

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
)

func TestREL01FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-01")
	for _, test := range []struct {
		name, source, want string
	}{
		{
			name: "request uses a propagated fixed timeout",
			source: `package app
import (
	"context"
	"net/http"
	"time"
)
func Fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = cancel
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.test", nil)
	if err != nil { return err }
	_, err = http.DefaultClient.Do(req)
	return err
}`,
			want: evaluator.StatusPass,
		},
		{
			name: "default HTTP client request has no timeout",
			source: `package app
import "net/http"
func Fetch() { _, _ = http.Get("https://api.example.test") }`,
			want: evaluator.StatusFail,
		},
		{
			name: "nonpositive timeout is rejected",
			source: `package app
import (
	"net/http"
)
func Fetch() error {
	client := &http.Client{Timeout: 0}
	_, err := client.Get("https://api.example.test")
	return err
}`,
			want: evaluator.StatusFail,
		},
		{
			name: "dynamic timeout cannot be verified",
			source: `package app
import (
	"context"
	"net/http"
	"time"
)
func Fetch(ctx context.Context, client *http.Client, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	_ = cancel
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.test", nil)
	if err != nil { return err }
	_, err = client.Do(req)
	return err
}`,
			want: evaluator.StatusUnknown,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/client/client.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-01 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestREL01FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-01")
	for _, test := range []struct {
		name, source, want string
	}{
		{"fetch uses a fixed AbortSignal timeout", `export async function Fetch(): Promise<Response> { return fetch('https://api.example.test', { signal: AbortSignal.timeout(3000) }); }`, evaluator.StatusPass},
		{"fetch without a timeout is rejected", `export async function Fetch(): Promise<Response> { return fetch('https://api.example.test'); }`, evaluator.StatusFail},
		{"nonpositive timeout is rejected", `export async function Fetch(): Promise<Response> { return fetch('https://api.example.test', { signal: AbortSignal.timeout(0) }); }`, evaluator.StatusFail},
		{"dynamic AbortSignal timeout is unknown", `export async function Fetch(milliseconds: number): Promise<Response> { const signal = AbortSignal.timeout(milliseconds); return fetch('https://api.example.test', { signal }); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-01 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func loadReliabilityPolicy(t *testing.T, id string) manifest.Policy {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "reliability")
	loaded, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range loaded {
		if policy.Manifest.ID == id {
			return policy
		}
	}
	t.Fatalf("%s policy is missing", id)
	return manifest.Policy{}
}
