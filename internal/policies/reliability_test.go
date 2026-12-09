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

func TestREL02FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-02")
	for _, test := range []struct {
		name, source, want string
	}{
		{
			name: "database query uses a propagated fixed timeout",
			source: `package app
import (
	"context"
	"database/sql"
	"time"
)
func Load(ctx context.Context, db *sql.DB) error {
	queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := db.QueryContext(queryCtx, "SELECT 1")
	return err
}`,
			want: evaluator.StatusPass,
		},
		{
			name: "database query without context fails",
			source: `package app
import "database/sql"
func Load(db *sql.DB) { _, _ = db.Query("SELECT 1") }`,
			want: evaluator.StatusFail,
		},
		{
			name: "zero database timeout fails",
			source: `package app
import (
	"context"
	"database/sql"
)
func Load(ctx context.Context, db *sql.DB) {
	queryCtx, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	_, _ = db.ExecContext(queryCtx, "UPDATE users SET active = true")
}`,
			want: evaluator.StatusFail,
		},
		{
			name: "dynamic database timeout is unknown",
			source: `package app
import (
	"context"
	"database/sql"
	"time"
)
func Load(ctx context.Context, db *sql.DB, timeout time.Duration) {
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, _ = db.ExecContext(queryCtx, "UPDATE users SET active = true")
}`,
			want: evaluator.StatusUnknown,
		},
		{
			name: "injected context deadline is unknown",
			source: `package app
import (
	"context"
	"database/sql"
)
func Load(ctx context.Context, db *sql.DB) { _, _ = db.QueryContext(ctx, "SELECT 1") }`,
			want: evaluator.StatusUnknown,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/client/client.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-02 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestREL02FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-02")
	for _, test := range []struct {
		name, source, want string
	}{
		{"query uses a fixed statement timeout", `import type { Client } from 'pg'; export function load(db: Client) { return db.query('SELECT 1', { statement_timeout: 1500 }); }`, evaluator.StatusPass},
		{"query without timeout fails", `import type { Client } from 'pg'; export function load(db: Client) { return db.query('SELECT 1'); }`, evaluator.StatusFail},
		{"zero timeout fails", `import type { Client } from 'pg'; export function load(db: Client) { return db.query('SELECT 1', { query_timeout: 0 }); }`, evaluator.StatusFail},
		{"negative timeout fails", `import type { Client } from 'pg'; export function load(db: Client) { return db.query('SELECT 1', { query_timeout: -1 }); }`, evaluator.StatusFail},
		{"dynamic timeout is unknown", `import type { Client } from 'pg'; export function load(db: Client, timeout: number) { return db.query('SELECT 1', { query_timeout: timeout }); }`, evaluator.StatusUnknown},
		{"dynamic options are unknown", `import type { Client } from 'pg'; export function load(db: Client, options: object) { return db.query('SELECT 1', options); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", "declare module 'pg' { export interface Client { query(sql: string, options?: { query_timeout?: number; statement_timeout?: number; timeout?: number } | object): Promise<unknown> } }\n")
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-02 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestREL03FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-03")
	for _, test := range []struct{ name, source, want string }{
		{"request propagates an incoming context", `package app
import (
	"context"
	"net/http"
)
func Fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.example.test", nil)
	if err != nil { return err }
	_, err = http.DefaultClient.Do(req)
	return err
}`, evaluator.StatusPass},
		{"request without context fails", `package app
import "net/http"
func Fetch() { _, _ = http.Get("https://api.example.test") }`, evaluator.StatusFail},
		{"background context fails", `package app
import (
	"context"
	"database/sql"
)
func Read(db *sql.DB) { _, _ = db.QueryContext(context.Background(), "SELECT 1") }`, evaluator.StatusFail},
		{"database query propagates an incoming context", `package app
import (
	"context"
	"database/sql"
)
func Read(ctx context.Context, db *sql.DB) { _, _ = db.QueryContext(ctx, "SELECT 1") }`, evaluator.StatusPass},
		{"unknown context source is unknown", `package app
import (
	"context"
	"database/sql"
)
func obtain() context.Context { return nil }
func Read(db *sql.DB) { _, _ = db.QueryContext(obtain(), "SELECT 1") }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/client/client.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-03 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want == evaluator.StatusFail && (len(result.Violations) == 0 || len(result.Violations[0].Evidence) == 0) {
				t.Fatalf("REL-03 Go violation lacks source evidence: %#v", result.Violations)
			}
			if test.want == evaluator.StatusUnknown && (len(result.Unknowns) == 0 || len(result.Unknowns[0].Evidence) == 0) {
				t.Fatalf("REL-03 Go unknown lacks source evidence: %#v", result.Unknowns)
			}
		})
	}
}

func TestREL03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-03")
	for _, test := range []struct{ name, source, want string }{
		{"fetch propagates an incoming AbortSignal", `export async function Fetch(signal: AbortSignal): Promise<Response> { return fetch('https://api.example.test', { signal }); }`, evaluator.StatusPass},
		{"fetch without a signal fails", `export async function Fetch(): Promise<Response> { return fetch('https://api.example.test'); }`, evaluator.StatusFail},
		{"timeout signal propagates cancellation", `export async function Fetch(): Promise<Response> { return fetch('https://api.example.test', { signal: AbortSignal.timeout(3000) }); }`, evaluator.StatusPass},
		{"dynamic options are unknown", `export async function Fetch(options: RequestInit): Promise<Response> { return fetch('https://api.example.test', options); }`, evaluator.StatusUnknown},
		{"database query propagates an AbortSignal", `import type { Client } from 'pg'; export function Read(db: Client, signal: AbortSignal) { return db.query('SELECT 1', { signal }); }`, evaluator.StatusPass},
		{"database query without a signal fails", `import type { Client } from 'pg'; export function Read(db: Client) { return db.query('SELECT 1'); }`, evaluator.StatusFail},
		{"dynamic database options are unknown", `import type { Client } from 'pg'; export function Read(db: Client, options: object) { return db.query('SELECT 1', options); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true,"lib":["ES2022","DOM"]},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", "declare module 'pg' { export interface Client { query(sql: string, options?: { signal?: AbortSignal } | object): Promise<unknown> } }\n")
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want == evaluator.StatusFail && (len(result.Violations) == 0 || len(result.Violations[0].Evidence) == 0) {
				t.Fatalf("REL-03 TypeScript violation lacks source evidence: %#v", result.Violations)
			}
			if test.want == evaluator.StatusUnknown && (len(result.Unknowns) == 0 || len(result.Unknowns[0].Evidence) == 0) {
				t.Fatalf("REL-03 TypeScript unknown lacks source evidence: %#v", result.Unknowns)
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
