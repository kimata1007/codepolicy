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

func TestREL04FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-04")
	classification := []map[string]any{{
		"selector": map[string]any{"kind": "operation", "name": "network.request", "path": "internal/client/client.go"},
		"values":   map[string]string{"retry_required": "true"},
	}}
	for _, test := range []struct {
		name, source, want string
	}{
		{"HTTP request runs in a retry callback", `package client
import (
	"net/http"
	retry "github.com/avast/retry-go/v4"
)
func Fetch() error {
	return retry.Do(func() error { _, err := http.Get("https://api.example.test"); return err })
}`, evaluator.StatusPass},
		{"classified HTTP request has no retry", `package client
import "net/http"
func Fetch() { _, _ = http.Get("https://api.example.test") }`, evaluator.StatusFail},
		{"retry callback is supplied by caller", `package client
import (
	"net/http"
	retry "github.com/avast/retry-go/v4"
)
func Fetch(callback func() error) {
	_, _ = http.Get("https://api.example.test")
	_ = retry.Do(callback)
}`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n\nrequire github.com/avast/retry-go/v4 v4.0.0\n\nreplace github.com/avast/retry-go/v4 => ./stubs/retry-go\n")
			writeReferenceSource(t, root, "stubs/retry-go/go.mod", "module github.com/avast/retry-go/v4\n\ngo 1.23\n")
			writeReferenceSource(t, root, "stubs/retry-go/retry.go", "package retry\ntype Option func()\nfunc Do(_ func() error, _ ...Option) error { return nil }\n")
			writeReferenceSource(t, root, "internal/client/client.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, classification)
			if result.Status != test.want {
				t.Fatalf("REL-04 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-04 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL04FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-04")
	classification := []map[string]any{{
		"selector": map[string]any{"kind": "operation", "name": "network.request", "path": "src/client.ts"},
		"values":   map[string]string{"retry_required": "true"},
	}}
	for _, test := range []struct {
		name, source, want string
	}{
		{"fetch runs in a p-retry callback", `import pRetry from 'p-retry'; export async function Fetch(): Promise<Response> { return pRetry(() => fetch('https://api.example.test')); }`, evaluator.StatusPass},
		{"classified fetch has no retry", `export async function Fetch(): Promise<Response> { return fetch('https://api.example.test'); }`, evaluator.StatusFail},
		{"retry callback is supplied by caller", `import pRetry from 'p-retry'; export async function Fetch(operation: () => Promise<unknown>): Promise<unknown> { await fetch('https://api.example.test'); return pRetry(operation); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/p-retry.d.ts", "declare module 'p-retry' { export default function pRetry<T>(operation: () => Promise<T>): Promise<T>; }\n")
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, classification)
			if result.Status != test.want {
				t.Fatalf("REL-04 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-04 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL04FromGoBackoffV5Source(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-04")
	root := t.TempDir()
	writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n\nrequire github.com/cenkalti/backoff/v5 v5.0.0\n\nreplace github.com/cenkalti/backoff/v5 => ./stubs/backoff\n")
	writeReferenceSource(t, root, "stubs/backoff/go.mod", "module github.com/cenkalti/backoff/v5\n\ngo 1.23\n")
	writeReferenceSource(t, root, "stubs/backoff/backoff.go", "package backoff\nimport \"context\"\ntype RetryOption func()\nfunc Retry[T any](_ context.Context, _ func() (T, error), _ ...RetryOption) (T, error) { var zero T; return zero, nil }\n")
	writeReferenceSource(t, root, "internal/client/client.go", `package client
import (
	"context"
	"net/http"
	"github.com/cenkalti/backoff/v5"
)
func Fetch() error {
	_, err := backoff.Retry(context.Background(), func() (struct{}, error) {
		_, err := http.Get("https://api.example.test")
		return struct{}{}, err
	})
	return err
}`)
	classification := []map[string]any{{
		"selector": map[string]any{"kind": "operation", "name": "network.request", "path": "internal/client/client.go"},
		"values":   map[string]string{"retry_required": "true"},
	}}
	result := evaluateArchitectureSource(t, policy, root, classification)
	if result.Status != evaluator.StatusPass {
		t.Fatalf("REL-04 from cenkalti/backoff v5 source = %s, want PASS; result: %#v", result.Status, result)
	}
}

func TestREL05FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-05")
	classification := []map[string]any{{
		"selector": map[string]any{"kind": "operation", "name": "network.request", "path": "internal/client/client.go"},
		"values":   map[string]string{"circuit_breaker_required": "true"},
	}}
	for _, test := range []struct {
		name, source, want string
	}{
		{"HTTP request runs in a gobreaker callback", `package client
import (
	"net/http"
	gobreaker "github.com/sony/gobreaker"
)
func Fetch() error {
	cb := &gobreaker.CircuitBreaker{}
	_, err := cb.Execute(func() (interface{}, error) { _, err := http.Get("https://api.example.test"); return nil, err })
	return err
}`, evaluator.StatusPass},
		{"classified HTTP request has no circuit breaker", `package client
import "net/http"
func Fetch() { _, _ = http.Get("https://api.example.test") }`, evaluator.StatusFail},
		{"circuit breaker callback is supplied by caller", `package client
import (
	"net/http"
	gobreaker "github.com/sony/gobreaker"
)
func Fetch(callback func() (interface{}, error), cb *gobreaker.CircuitBreaker) {
	_, _ = http.Get("https://api.example.test")
	_, _ = cb.Execute(callback)
}`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n\nrequire github.com/sony/gobreaker v0.5.0\n\nreplace github.com/sony/gobreaker => ./stubs/gobreaker\n")
			writeReferenceSource(t, root, "stubs/gobreaker/go.mod", "module github.com/sony/gobreaker\n\ngo 1.23\n")
			writeReferenceSource(t, root, "stubs/gobreaker/gobreaker.go", "package gobreaker\ntype CircuitBreaker struct{}\nfunc (*CircuitBreaker) Execute(req func() (interface{}, error)) (interface{}, error) { return nil, nil }\n")
			writeReferenceSource(t, root, "internal/client/client.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, classification)
			if result.Status != test.want {
				t.Fatalf("REL-05 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-05 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL05FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-05")
	classification := []map[string]any{{
		"selector": map[string]any{"kind": "operation", "name": "network.request", "path": "src/client.ts"},
		"values":   map[string]string{"circuit_breaker_required": "true"},
	}}
	for _, test := range []struct {
		name, source, want string
	}{
		{"fetch runs in a cockatiel circuit breaker", `import { ConsecutiveBreaker, Policy, circuitBreaker } from 'cockatiel'; const breaker = circuitBreaker(Policy.handleAll(), { halfOpenAfter: 1000, breaker: new ConsecutiveBreaker(5) }); export async function Fetch(): Promise<Response> { return breaker.execute(() => fetch('https://api.example.test')); }`, evaluator.StatusPass},
		{"classified fetch has no circuit breaker", `export async function Fetch(): Promise<Response> { return fetch('https://api.example.test'); }`, evaluator.StatusFail},
		{"circuit breaker callback is supplied by caller", `import { ConsecutiveBreaker, Policy, circuitBreaker } from 'cockatiel'; const breaker = circuitBreaker(Policy.handleAll(), { halfOpenAfter: 1000, breaker: new ConsecutiveBreaker(5) }); export async function Fetch(operation: () => Promise<unknown>): Promise<unknown> { await fetch('https://api.example.test'); return breaker.execute(operation); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/cockatiel.d.ts", `declare module 'cockatiel' {
  export class ConsecutiveBreaker { constructor(threshold: number); }
  export class Policy { static handleAll(): Policy; }
  export class CircuitBreakerPolicy { execute<T>(operation: () => Promise<T>): Promise<T>; }
  export function circuitBreaker(policy: Policy, options: { halfOpenAfter: number; breaker: ConsecutiveBreaker }): CircuitBreakerPolicy;
}`)
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, classification)
			if result.Status != test.want {
				t.Fatalf("REL-05 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-05 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL06FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-06")
	for _, test := range []struct {
		name, option, want string
	}{
		{"retry has finite attempt limit", "retry.Attempts(3)", evaluator.StatusPass},
		{"retry explicitly retries until success", "retry.Attempts(0)", evaluator.StatusFail},
		{"retry uses UntilSucceeded", "retry.UntilSucceeded()", evaluator.StatusFail},
		{"retry attempt limit is dynamic", "retry.Attempts(attempts)", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n\nrequire github.com/avast/retry-go v4.6.0+incompatible\n\nreplace github.com/avast/retry-go => ./stubs/retry\n")
			writeReferenceSource(t, root, "stubs/retry/go.mod", "module github.com/avast/retry-go\n\ngo 1.23\n")
			writeReferenceSource(t, root, "stubs/retry/retry.go", "package retry\ntype Option func()\nfunc Attempts(uint) Option { return nil }\nfunc UntilSucceeded() Option { return nil }\nfunc Do(func() error, ...Option) error { return nil }\n")
			writeReferenceSource(t, root, "internal/client/client.go", `package client
import retry "github.com/avast/retry-go"
func Fetch(attempts uint) error {
	return retry.Do(func() error { return nil }, `+test.option+`)
}`)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-06 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-06 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-06")
	for _, test := range []struct {
		name, source, want string
	}{
		{"p-retry has a finite retry count", `import pRetry from 'p-retry'; export function Fetch() { return pRetry(() => fetch('https://api.example.test'), { retries: 3 }); }`, evaluator.StatusPass},
		{"p-retry uses Infinity", `import pRetry from 'p-retry'; export function Fetch() { return pRetry(() => fetch('https://api.example.test'), { retries: Infinity }); }`, evaluator.StatusFail},
		{"p-retry retry count is dynamic", `import pRetry from 'p-retry'; declare const retries: number; export function Fetch() { return pRetry(() => fetch('https://api.example.test'), { retries }); }`, evaluator.StatusUnknown},
		{"async-retry default is unlimited", `import retry from 'async-retry'; export function Fetch() { return retry({}, async () => fetch('https://api.example.test')); }`, evaluator.StatusFail},
		{"async-retry has a finite retry count", `import retry from 'async-retry'; export function Fetch() { return retry({ retries: 3 }, async () => fetch('https://api.example.test')); }`, evaluator.StatusPass},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/p-retry.d.ts", `declare module 'p-retry' { export default function pRetry<T>(fn: () => Promise<T>, options?: { retries?: number }): Promise<T>; }`)
			writeReferenceSource(t, root, "src/async-retry.d.ts", `declare module 'async-retry' { export default function retry<T>(options: { retries?: number }, fn: () => Promise<T>): Promise<T>; }`)
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-06 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL06FromHandwrittenGoRetryLoop(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-06")
	for _, test := range []struct {
		name, condition, want string
	}{
		{"infinite retry loop", "", evaluator.StatusFail},
		{"retry loop has finite attempt count", "attempt < 3", evaluator.StatusPass},
		{"retry loop bound is dynamic", "attempt < maxAttempts", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			loop := "for {"
			if test.condition != "" {
				loop = "for attempt := 0; " + test.condition + "; attempt++ {"
			}
			writeReferenceSource(t, root, "internal/client/client.go", `package client
import "net/http"
func Fetch() (*http.Response, error) {
	var response *http.Response
	var err error
	`+loop+`
		response, err = http.Get("https://api.example.test")
		if err == nil { return response, nil }
	}
	return response, err
}`)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-06 from handwritten Go loop = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-06 Go loop non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL06FromHandwrittenTypeScriptRetryLoop(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-06")
	for _, test := range []struct {
		name, header, want string
	}{
		{"infinite retry loop", "while (true)", evaluator.StatusFail},
		{"retry loop has finite attempt count", "for (let attempt = 0; attempt < 3; attempt++)", evaluator.StatusPass},
		{"retry loop bound is dynamic", "for (let attempt = 0; attempt < maxAttempts; attempt++)", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/client.ts", `export async function Fetch(maxAttempts = 3): Promise<Response> {
			`+test.header+` {
				try { return await fetch('https://api.example.test'); }
				catch (error) { continue; }
			}
			throw new Error('retry limit reached');
		}`)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-06 from handwritten TypeScript loop = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-06 TypeScript loop non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL06FromGoDatabaseRetryLoop(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-06")
	root := t.TempDir()
	writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
	writeReferenceSource(t, root, "internal/store/store.go", `package store
import "database/sql"
func Save(db *sql.DB) error {
	for {
		_, err := db.Exec("UPDATE orders SET status = 'done'")
		if err == nil { return nil }
	}
}`)
	result := evaluateArchitectureSource(t, policy, root, nil)
	if result.Status != evaluator.StatusFail {
		t.Fatalf("REL-06 from Go database retry loop = %s, want FAIL; result: %#v", result.Status, result)
	}
	if len(result.Violations) == 0 || len(result.Violations[0].Evidence) == 0 {
		t.Fatalf("REL-06 Go database retry loop finding lacks source evidence: %#v", result)
	}
}

func TestREL06FromTypeScriptDatabaseRetryLoop(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-06")
	root := t.TempDir()
	writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
	writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export interface Client { query(sql: string): Promise<unknown>; } }`)
	writeReferenceSource(t, root, "src/store.ts", `import type { Client } from 'pg'; export async function Save(db: Client): Promise<void> {
	while (true) {
		try { await db.query('UPDATE orders SET status = done'); return; }
		catch (error) { continue; }
	}
}`)
	result := evaluateArchitectureSource(t, policy, root, nil)
	if result.Status != evaluator.StatusFail {
		t.Fatalf("REL-06 from TypeScript database retry loop = %s, want FAIL; result: %#v", result.Status, result)
	}
	if len(result.Violations) == 0 || len(result.Violations[0].Evidence) == 0 {
		t.Fatalf("REL-06 TypeScript database retry loop finding lacks source evidence: %#v", result)
	}
}

func TestREL07FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-07")
	for _, test := range []struct {
		name, source, want string
	}{
		{"error is propagated to caller", `package app
import "os"
func create() (string, error) { return os.MkdirTemp("", "codepolicy") }`, evaluator.StatusPass},
		{"error is explicitly checked", `package app
import "os"
func create() error { _, err := os.MkdirTemp("", "codepolicy"); if err != nil { return err }; return nil }`, evaluator.StatusPass},
		{"error result is assigned to blank identifiers", `package app
import "os"
func create() { _, _ = os.MkdirTemp("", "codepolicy") }`, evaluator.StatusFail},
		{"error variable is later discarded", `package app
import "os"
func create() { name, err := os.MkdirTemp("", "codepolicy"); _ = name; _ = err }`, evaluator.StatusFail},
		{"error is passed through an unresolved handling expression", `package app
func create() { consume(doWork()) }
func doWork() error { return nil }
func consume(error) {}`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-07 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-07 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL07FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-07")
	for _, test := range []struct {
		name, source, want string
	}{
		{"rejection propagates to caller", `export async function run(): Promise<Response> { return await fetch('https://api.example.test'); }`, evaluator.StatusPass},
		{"promise result is discarded", `export function run(): void { fetch('https://api.example.test'); }`, evaluator.StatusFail},
		{"empty catch swallows rejection", `export async function run(): Promise<void> { try { await fetch('https://api.example.test'); } catch {} }`, evaluator.StatusFail},
		{"promise result use is unresolved", `export function run(): void { const pending = fetch('https://api.example.test'); console.log(pending); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-07 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-07 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL08FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-08")
	for _, test := range []struct {
		name, production, testSource, want string
	}{
		{"production code has no panic-like operation", `package app
func run() {}`, "", evaluator.StatusPass},
		{"production panic is rejected", `package app
func run() { panic("failed") }`, "", evaluator.StatusFail},
		{"production process exit is rejected", `package app
import "os"
func run() { os.Exit(1) }`, "", evaluator.StatusFail},
		{"process terminator interface is unresolved", `package app
type ProcessTerminator interface { Exit(int) }
func run(process ProcessTerminator) { process.Exit(1) }`, "", evaluator.StatusUnknown},
		{"test-only panic is ignored", `package app
func run() {}`, `package app
func TestRun() { panic("expected") }`, evaluator.StatusPass},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", test.production)
			if test.testSource != "" {
				writeReferenceSource(t, root, "internal/app/app_test.go", test.testSource)
			}
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-08 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-08 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL08FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-08")
	for _, test := range []struct {
		name, path, source, want string
	}{
		{"production code has no panic-like operation", "src/client.ts", `export function run() { return 1; }`, evaluator.StatusPass},
		{"production process exit is rejected", "src/client.ts", `import process from 'node:process'; export function run() { process.exit(1); }`, evaluator.StatusFail},
		{"production process abort is rejected", "src/client.ts", `import process from 'node:process'; export function run() { process.abort(); }`, evaluator.StatusFail},
		{"dynamic process receiver is unknown", "src/client.ts", `declare const process: any; export function run() { process.exit(1); }`, evaluator.StatusUnknown},
		{"test-only process exit is ignored", "src/__tests__/client.test.ts", `import process from 'node:process'; export function run() { process.exit(1); }`, evaluator.StatusPass},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/process.d.ts", `declare module 'node:process' { const process: { exit(code?: number): never; abort(): never }; export default process; }`)
			writeReferenceSource(t, root, test.path, test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-08 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-08 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL09FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-09")
	for _, test := range []struct {
		name, source, want string
	}{
		{"direct close covers every exit", `package app
import "os"
func OpenFile(path string) { file, _ := os.Open(path); _ = file.Close() }`, evaluator.StatusPass},
		{"conditional close misses an exit path", `package app
import "os"
func run(path string, closeFile bool) error { file, err := os.Open(path); if err != nil { return err }; if closeFile { _ = file.Close() }; return nil }`, evaluator.StatusFail},
		{"returned handle has unresolved ownership", `package app
import "os"
func open(path string) (*os.File, error) { return os.Open(path) }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "main.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-09 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-09 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL09FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-09")
	for _, test := range []struct {
		name, source, want string
	}{
		{"direct stream close covers every exit", `import { createReadStream } from 'node:fs'; export function run(path: string) { const stream = createReadStream(path); stream.close(); }`, evaluator.StatusPass},
		{"conditional close misses an exit path", `import { createReadStream } from 'node:fs'; export function run(path: string, closeStream: boolean) { const stream = createReadStream(path); if (closeStream) stream.close(); }`, evaluator.StatusFail},
		{"dynamic resource handle is unknown", `import { createReadStream } from 'node:fs'; export function run(path: string) { const stream: any = createReadStream(path); stream.close(); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/fs.d.ts", `declare module 'node:fs' { export interface ReadStream { close(): void; destroy(): void; } export function createReadStream(path: string): ReadStream; }`)
			writeReferenceSource(t, root, "src/client.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("REL-09 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-09 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL10FromGoSource(t *testing.T) {
	policy := loadReliabilityPolicy(t, "REL-10")
	for _, test := range []struct {
		name, source string
		checkMethod  bool
		want         string
	}{
		{"successful idempotency check guards update", `package app
import "errors"
type Processor struct { complete bool }
func (p *Processor) CheckRequest(key string) error { if key == "" { return errors.New("missing key") }; return nil }
func (p *Processor) Apply(key string) error { if err := p.CheckRequest(key); err != nil { return err }; p.complete = true; return nil }`, true, evaluator.StatusPass},
		{"update without a check fails", `package app
type Processor struct { complete bool }
func (p *Processor) Apply(key string) error { p.complete = true; return nil }`, true, evaluator.StatusFail},
		{"boolean check semantics are unknown", `package app
type Processor struct { complete bool }
func (p *Processor) CheckRequest(key string) bool { return key != "" }
func (p *Processor) Apply(key string) error { if !p.CheckRequest(key) { return nil }; p.complete = true; return nil }`, true, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", test.source)
			values := map[string]string{"idempotency_required": "true"}
			if test.checkMethod {
				values["idempotency_check_methods"] = "CheckRequest"
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "Apply", "path": "internal/app/app.go"}, "values": values}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("REL-10 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-10 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestREL10FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadReliabilityPolicy(t, "REL-10")
	for _, test := range []struct {
		name, source string
		checkMethod  bool
		want         string
	}{
		{"successful boolean check guards update", `export class Processor { private complete = false; private checkRequest(key: string): boolean { return key.length > 0; } apply(key: string): boolean { if (!this.checkRequest(key)) return false; this.complete = true; return true; } }`, true, evaluator.StatusPass},
		{"update without a check fails", `export class Processor { private complete = false; apply(key: string): boolean { this.complete = true; return true; } }`, true, evaluator.StatusFail},
		{"check call without a guard is unknown", `export class Processor { private complete = false; private checkRequest(key: string): boolean { return key.length > 0; } apply(key: string): boolean { this.checkRequest(key); this.complete = true; return true; } }`, true, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/app.ts", test.source)
			values := map[string]string{"idempotency_required": "true"}
			if test.checkMethod {
				values["idempotency_check_methods"] = "checkRequest"
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "apply", "path": "src/app.ts"}, "values": values}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("REL-10 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("REL-10 TypeScript non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestOBS06FromGoSource(t *testing.T) {
	policy := loadObservabilityPolicy(t, "OBS-06")
	for _, test := range []struct {
		name, source, modules, want string
	}{
		{"structured slog module is allowed", `package app
import "log/slog"
func Run() { slog.Info("ready") }`, "log/slog", evaluator.StatusPass},
		{"standard log is rejected", `package app
import "log"
func Run() { log.Print("ready") }`, "log/slog", evaluator.StatusFail},
		{"missing logger configuration is unknown", `package app
import "log"
func Run() { log.Print("ready") }`, "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/app/app.go", test.source)
			var declarations []map[string]any
			if test.modules != "" {
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Run", "path": "internal/app/app.go"}, "values": map[string]string{"structured_logger_modules": test.modules}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("OBS-06 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-06 Go non-pass result lacks source evidence: %#v", result)
			}
		})
	}
}

func TestOBS06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadObservabilityPolicy(t, "OBS-06")
	for _, test := range []struct {
		name, source, modules, want string
	}{
		{"configured pino module is allowed", `import pino from 'pino'; const logger = pino(); export function run() { logger.info("ready"); }`, "pino", evaluator.StatusPass},
		{"console logger is rejected", `export function run() { console.info("ready"); }`, "pino", evaluator.StatusFail},
		{"missing logger configuration is unknown", `export function run() { console.info("ready"); }`, "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pino.d.ts", `declare module 'pino' { interface Logger { info(message: string): void; } function pino(): Logger; export default pino; }`)
			writeReferenceSource(t, root, "src/app.ts", test.source)
			var declarations []map[string]any
			if test.modules != "" {
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": "run", "path": "src/app.ts"}, "values": map[string]string{"structured_logger_modules": test.modules}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("OBS-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if result.Status != evaluator.StatusPass && (len(result.Violations)+len(result.Unknowns) == 0 || len(append(result.Violations, result.Unknowns...)[0].Evidence) == 0) {
				t.Fatalf("OBS-06 TypeScript non-pass result lacks source evidence: %#v", result)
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

func loadObservabilityPolicy(t *testing.T, id string) manifest.Policy {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "observability")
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
