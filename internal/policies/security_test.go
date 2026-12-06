package policies

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kimata1007/codepolicy/internal/cli"
	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

func TestSEC01FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-01 policy is missing")
	}
	tests := []struct {
		name         string
		body         string
		classifyAuth bool
		want         string
	}{
		{name: "protected route calls authentication", body: "func Authenticate(*http.Request) bool { return true }\nfunc Handle(w http.ResponseWriter, r *http.Request) { _ = Authenticate(r) }", classifyAuth: true, want: evaluator.StatusPass},
		{name: "protected route omits authentication", body: "func Handle(w http.ResponseWriter, r *http.Request) {}", want: evaluator.StatusFail},
		{name: "protected route has unresolved call", body: "var callback func(*http.Request) bool\nfunc Handle(w http.ResponseWriter, r *http.Request) { _ = callback(r) }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			contents := "package httpapi\nimport \"net/http\"\n" + test.body + "\nfunc Register() { http.HandleFunc(\"GET /orders\", Handle) }\n"
			writeReferenceSource(t, root, "internal/httpapi/http.go", contents)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/httpapi/http.go"},
				"values":   map[string]string{"authentication_required": "true"},
			}}
			if test.classifyAuth {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Authenticate", "path": "internal/httpapi/http.go"},
					"values":   map[string]string{"security_role": "authentication"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-01 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC01FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-01 policy is missing")
	}
	for _, test := range []struct {
		name        string
		authCall    bool
		dynamicPath bool
		want        string
	}{
		{name: "classified handler calls authentication", authCall: true, want: evaluator.StatusPass},
		{name: "classified handler omits authentication", want: evaluator.StatusFail},
		{name: "dynamic route path is unknown", authCall: true, dynamicPath: true, want: evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "node_modules/express/package.json", `{"types":"index.d.ts"}`)
			writeReferenceSource(t, root, "node_modules/express/index.d.ts", `export interface Application { get(path: string, handler: (...args: any[]) => void): void }`)
			route := `"/orders"`
			if test.dynamicPath {
				route = "getRoute()"
			}
			authCall := ""
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "src/app.ts"},
				"values":   map[string]string{"authentication_required": "true"},
			}}
			if test.authCall {
				authCall = "Authenticate();"
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Authenticate", "path": "src/app.ts"},
					"values":   map[string]string{"security_role": "authentication"},
				})
			}
			writeReferenceSource(t, root, "src/app.ts", `import type { Application } from "express";
function Authenticate(): void {}
function Handle(): void { `+authCall+` }
function Register(app: Application): void { app.get(`+route+`, Handle); }
function getRoute(): string { return "/orders"; }
`)
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-01 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want == evaluator.StatusFail || test.want == evaluator.StatusUnknown {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC02FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-02" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-02 policy is missing")
	}
	if _, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Capabilities(ast.CapabilitiesForThisVersion()),
	).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile SEC-02: %v", err)
	}
	tests := []struct {
		name         string
		body         string
		classifyAuth bool
		want         string
	}{
		{
			name: "authorization precedes database update",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	if err := Authorize(); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			classifyAuth: true,
			want:         evaluator.StatusPass,
		},
		{
			name: "conditional authorization can be bypassed",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context, skip bool) error {
	if !skip {
		if err := Authorize(); err != nil { return err }
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			classifyAuth: true,
			want:         evaluator.StatusFail,
		},
		{
			name: "database update without authorization is rejected",
			body: "func Update(db *sql.DB, ctx context.Context) error { _, err := db.ExecContext(ctx, \"UPDATE records SET value = 1\"); return err }",
			want: evaluator.StatusFail,
		},
		{
			name: "unchecked authorization error is unknown",
			body: `func Authorize() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	_ = Authorize()
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			classifyAuth: true,
			want:         evaluator.StatusUnknown,
		},
		{
			name: "unclassified preceding call is unknown",
			body: `func Check() error { return nil }
func Update(db *sql.DB, ctx context.Context) error {
	if err := Check(); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
	return err
}`,
			want: evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			contents := "package updates\nimport (\"context\"; \"database/sql\")\n" + test.body + "\n"
			writeReferenceSource(t, root, "internal/updates/updates.go", contents)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Update", "path": "internal/updates/updates.go"},
				"values":   map[string]string{"authorization_required": "true"},
			}}
			if test.classifyAuth {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Authorize", "path": "internal/updates/updates.go"},
					"values":   map[string]string{"security_role": "authorization"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-02 from source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC03FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-03" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-03 policy is missing")
	}
	tests := []struct {
		name          string
		authorization string
		classifyAuth  bool
		want          string
	}{
		{name: "authorization guards cross-function update", authorization: "if err := Authorize(); err != nil { return err }", classifyAuth: true, want: evaluator.StatusPass},
		{name: "cross-function update bypasses authorization", want: evaluator.StatusFail},
		{name: "unclassified preceding check is unknown", authorization: "if err := Check(); err != nil { return err }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/httpapi/auth.go", `package httpapi
func Authorize() error { return nil }
func Check() error { return nil }
`)
			writeReferenceSource(t, root, "internal/httpapi/handler.go", `package httpapi
import ("context"; "database/sql")
func Handle(db *sql.DB, ctx context.Context) error {
  `+test.authorization+`
  return Update(db, ctx)
}
`)
			writeReferenceSource(t, root, "internal/httpapi/storage.go", `package httpapi
import ("context"; "database/sql")
func Update(db *sql.DB, ctx context.Context) error {
  _, err := db.ExecContext(ctx, "UPDATE records SET value = 1")
  return err
}
`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/httpapi/handler.go"},
				"values":   map[string]string{"authorization_required": "true"},
			}}
			if test.classifyAuth {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Authorize", "path": "internal/httpapi/auth.go"},
					"values":   map[string]string{"security_role": "authorization"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-03 from Go source = %s, want %s; result: %#v; flow: %s", result.Status, test.want, result, securityFlowDebug(system))
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "SEC-03" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("SEC-03 policy is missing")
	}
	tests := []struct {
		name          string
		authorization string
		classifyAuth  bool
		want          string
	}{
		{name: "awaited authorization guards cross-function update", authorization: "await authorize();", classifyAuth: true, want: evaluator.StatusPass},
		{name: "cross-function update bypasses authorization", want: evaluator.StatusFail},
		{name: "unclassified preceding check is unknown", authorization: "check();", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "node_modules/pg/index.d.ts", `export declare function query(sql: string): Promise<unknown>;`)
			writeReferenceSource(t, root, "src/auth.ts", `export function authorize(): void {}
export function check(): void {}`)
			writeReferenceSource(t, root, "src/storage.ts", `import { query } from "pg";
export async function updateRecord(): Promise<void> { await query("UPDATE records SET value = 1"); }`)
			writeReferenceSource(t, root, "src/handler.ts", `import { authorize, check } from "./auth";
import { updateRecord } from "./storage";
export async function handle(): Promise<void> {
  `+test.authorization+`
  await updateRecord();
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "handle", "path": "src/handler.ts"},
				"values":   map[string]string{"authorization_required": "true"},
			}}
			if test.classifyAuth {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "authorize", "path": "src/auth.ts"},
					"values":   map[string]string{"security_role": "authorization"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC04FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-04")
	tests := []struct {
		name       string
		check      string
		classify   bool
		permission string
		want       string
	}{
		{name: "matching administrator permission guards update", check: "CanDeleteUsers()", classify: true, permission: "users:delete", want: evaluator.StatusPass},
		{name: "administrator update has no permission check", permission: "users:delete", want: evaluator.StatusFail},
		{name: "unclassified preceding check is unknown", check: "Check()", permission: "users:delete", want: evaluator.StatusUnknown},
		{name: "mismatched declared permission is unknown", check: "CanDeleteUsers()", classify: true, permission: "users:read", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/httpapi/auth.go", "package httpapi\nfunc CanDeleteUsers() {}\nfunc Check() {}\n")
			writeReferenceSource(t, root, "internal/httpapi/handler.go", `package httpapi
import ("context"; "database/sql")
func DeleteUser(db *sql.DB, ctx context.Context) error {
  `+test.check+`
  _, err := db.ExecContext(ctx, "UPDATE users SET active = false WHERE id = 1")
  return err
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "DeleteUser", "path": "internal/httpapi/handler.go"},
				"values":   map[string]string{"admin_operation": "true", "required_permission": test.permission},
			}}
			if test.classify {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "CanDeleteUsers", "path": "internal/httpapi/auth.go"},
					"values":   map[string]string{"security_role": "administrator_authorization", "permission": "users:delete"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-04 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC04FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-04")
	tests := []struct {
		name       string
		check      string
		classify   bool
		permission string
		want       string
	}{
		{name: "matching administrator permission guards update", check: "await canDeleteUsers();", classify: true, permission: "users:delete", want: evaluator.StatusPass},
		{name: "administrator update has no permission check", permission: "users:delete", want: evaluator.StatusFail},
		{name: "unclassified preceding check is unknown", check: "await check();", permission: "users:delete", want: evaluator.StatusUnknown},
		{name: "mismatched declared permission is unknown", check: "await canDeleteUsers();", classify: true, permission: "users:read", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "node_modules/pg/index.d.ts", `export declare function query(sql: string): Promise<unknown>;`)
			writeReferenceSource(t, root, "src/auth.ts", `export async function canDeleteUsers(): Promise<void> {}
export async function check(): Promise<void> {}`)
			writeReferenceSource(t, root, "src/handler.ts", `import { query } from "pg";
import { canDeleteUsers, check } from "./auth";
export async function deleteUser(): Promise<void> {
  `+test.check+`
  await query("UPDATE users SET active = false WHERE id = 1");
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "deleteUser", "path": "src/handler.ts"},
				"values":   map[string]string{"admin_operation": "true", "required_permission": test.permission},
			}}
			if test.classify {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "canDeleteUsers", "path": "src/auth.ts"},
					"values":   map[string]string{"security_role": "administrator_authorization", "permission": "users:delete"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-04 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC05FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-05")
	tests := []struct {
		name     string
		check    string
		classify bool
		want     string
	}{
		{name: "validated external parameter reaches update", check: "ValidateInput(input)", classify: true, want: evaluator.StatusPass},
		{name: "external parameter reaches update without validation", want: evaluator.StatusFail},
		{name: "unclassified call receives external parameter", check: "CheckInput(input)", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/httpapi/validation.go", "package httpapi\nfunc ValidateInput(string) {}\nfunc CheckInput(string) {}\n")
			writeReferenceSource(t, root, "internal/httpapi/handler.go", `package httpapi
import ("context"; "database/sql")
var db *sql.DB
var ctx context.Context
func Handle(input string) error {
  `+test.check+`
  _, err := db.ExecContext(ctx, "UPDATE users SET name = ?", input)
  return err
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handle", "path": "internal/httpapi/handler.go"},
				"values":   map[string]string{"external_input_required": "true"},
			}}
			if test.classify {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "ValidateInput", "path": "internal/httpapi/validation.go"},
					"values":   map[string]string{"security_role": "input_validation", "validation_behavior": "fail_closed"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-05 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC05FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-05")
	tests := []struct {
		name     string
		check    string
		classify bool
		want     string
	}{
		{name: "validated external parameter reaches update", check: "await validateInput(input);", classify: true, want: evaluator.StatusPass},
		{name: "external parameter reaches update without validation", want: evaluator.StatusFail},
		{name: "unclassified call receives external parameter", check: "await checkInput(input);", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "node_modules/pg/index.d.ts", `export declare function query(sql: string, ...values: unknown[]): Promise<unknown>;`)
			writeReferenceSource(t, root, "src/validation.ts", `export async function validateInput(value: string): Promise<void> {}
export async function checkInput(value: string): Promise<void> {}`)
			writeReferenceSource(t, root, "src/handler.ts", `import { query } from "pg";
import { validateInput, checkInput } from "./validation";
export async function handle(input: string): Promise<void> {
  `+test.check+`
  await query("UPDATE users SET name = $1", input);
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "handle", "path": "src/handler.ts"},
				"values":   map[string]string{"external_input_required": "true"},
			}}
			if test.classify {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "validateInput", "path": "src/validation.ts"},
					"values":   map[string]string{"security_role": "input_validation", "validation_behavior": "fail_closed"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-05 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestSEC09FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-09")
	tests := []struct {
		name       string
		variable   string
		classified bool
		want       string
	}{
		{name: "classified credential literal fails", variable: "apiToken", classified: true, want: evaluator.StatusFail},
		{name: "credential-like name without classification is unknown", variable: "password", want: evaluator.StatusUnknown},
		{name: "ordinary string literal passes", variable: "displayName", want: evaluator.StatusPass},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "credentials.go", "package app\nconst "+test.variable+" string = \"fixture-secret\"\nfunc use() string { return "+test.variable+" }\n")
			var declarations []map[string]any
			if test.classified {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "language_specific.go_const", "name": test.variable, "path": "credentials.go"},
					"values":   map[string]string{"security_role": "credential"},
				})
			}
			if test.classified {
				system := analyzeSecuritySource(t, root, declarations)
				encoded, err := model.CanonicalJSON(system)
				if err != nil {
					t.Fatalf("encode analyzed model: %v", err)
				}
				if bytes.Contains(encoded, []byte("fixture-secret")) {
					t.Fatal("analyzed model exposes a hard-coded credential literal")
				}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-09 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC09FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-09")
	tests := []struct {
		name       string
		variable   string
		classified bool
		want       string
	}{
		{name: "classified credential literal fails", variable: "apiToken", classified: true, want: evaluator.StatusFail},
		{name: "credential-like name without classification is unknown", variable: "password", want: evaluator.StatusUnknown},
		{name: "ordinary string literal passes", variable: "displayName", want: evaluator.StatusPass},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/credentials.ts", "export const "+test.variable+" = \"fixture-secret\";\nexport function use(): string { return "+test.variable+"; }\n")
			var declarations []map[string]any
			if test.classified {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "data", "name": test.variable, "path": "src/credentials.ts"},
					"values":   map[string]string{"security_role": "credential"},
				})
			}
			if test.classified {
				system := analyzeSecuritySource(t, root, declarations)
				encoded, err := model.CanonicalJSON(system)
				if err != nil {
					t.Fatalf("encode analyzed model: %v", err)
				}
				if bytes.Contains(encoded, []byte("fixture-secret")) {
					t.Fatal("analyzed model exposes a hard-coded credential literal")
				}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-09 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC08FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-08")
	tests := []struct {
		name        string
		preparation string
		classify    bool
		want        string
	}{
		{name: "classified encryption precedes update", preparation: "input = EncryptInput(input)", classify: true, want: evaluator.StatusPass},
		{name: "update has no encryption call", want: evaluator.StatusFail},
		{name: "unclassified transformation precedes update", preparation: "input = TransformInput(input)", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "handler.go", `package app
import ("context"; "database/sql")
var db *sql.DB
var ctx context.Context
func EncryptInput(input string) string { return input }
func TransformInput(input string) string { return input }
func saveUser(input string) error {
  `+test.preparation+`
  _, err := db.ExecContext(ctx, "UPDATE users SET name = ?", input)
  return err
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "saveUser", "path": "handler.go"},
				"values":   map[string]string{"encryption_required": "true"},
			}}
			if test.classify {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "EncryptInput", "path": "handler.go"},
					"values":   map[string]string{"security_role": "encryption"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-08 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC08FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-08")
	tests := []struct {
		name        string
		preparation string
		classify    bool
		want        string
	}{
		{name: "classified encryption precedes update", preparation: "input = encryptInput(input);", classify: true, want: evaluator.StatusPass},
		{name: "update has no encryption call", want: evaluator.StatusFail},
		{name: "unclassified transformation precedes update", preparation: "input = transformInput(input);", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "node_modules/pg/index.d.ts", `export declare function query(sql: string, ...values: unknown[]): Promise<unknown>;`)
			writeReferenceSource(t, root, "src/handler.ts", `import { query } from "pg";
function encryptInput(input: string): string { return input; }
function transformInput(input: string): string { return input; }
export async function saveUser(input: string): Promise<void> {
  `+test.preparation+`
  await query("UPDATE users SET name = $1", input);
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "saveUser", "path": "src/handler.ts"},
				"values":   map[string]string{"encryption_required": "true"},
			}}
			if test.classify {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "encryptInput", "path": "src/handler.ts"},
					"values":   map[string]string{"security_role": "encryption"},
				})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-08 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC07FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-07")
	tests := []struct {
		name string
		url  string
		want string
	}{
		{name: "classified literal HTTP request fails", url: `"http://example.test/api"`, want: evaluator.StatusFail},
		{name: "classified literal HTTPS request passes", url: `"https://example.test/api"`, want: evaluator.StatusPass},
		{name: "dynamic request scheme is unknown", url: "target", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "handler.go", `package app
import "net/http"
func Handler(target string) error {
  _, err := http.Get(`+test.url+`)
  return err
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Handler", "path": "handler.go"},
				"values":   map[string]string{"plaintext_http_forbidden": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-07 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC07FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-07")
	tests := []struct {
		name string
		url  string
		want string
	}{
		{name: "classified literal HTTP request fails", url: `"http://example.test/api"`, want: evaluator.StatusFail},
		{name: "classified literal HTTPS request passes", url: `"https://example.test/api"`, want: evaluator.StatusPass},
		{name: "dynamic request scheme is unknown", url: "target", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/handler.ts", `export async function handler(target: string): Promise<Response> {
  return fetch(`+test.url+`);
}`)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "handler", "path": "src/handler.ts"},
				"values":   map[string]string{"plaintext_http_forbidden": "true"},
			}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("SEC-07 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC06FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-06")
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "verification disabled in TLS config", body: "return &tls.Config{InsecureSkipVerify: true}", want: evaluator.StatusFail},
		{name: "verification explicitly enabled in TLS config", body: "return &tls.Config{InsecureSkipVerify: false}", want: evaluator.StatusPass},
		{name: "dynamic verification setting is unknown", body: "skip := shouldSkip(); return &tls.Config{InsecureSkipVerify: skip}", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "tlsconfig.go", `package app
import "crypto/tls"
func shouldSkip() bool { return true }
func config() *tls.Config {
  `+test.body+`
}`)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("SEC-06 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-06")
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "verification disabled in HTTPS agent", body: "new Agent({ rejectUnauthorized: false });", want: evaluator.StatusFail},
		{name: "verification explicitly enabled in HTTPS agent", body: "new Agent({ rejectUnauthorized: true });", want: evaluator.StatusPass},
		{name: "dynamic verification setting is unknown", body: "const options: { rejectUnauthorized: boolean } = { rejectUnauthorized: flag }; new Agent(options);", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"ESNext","moduleResolution":"bundler","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/https.d.ts", `declare module "node:https" {
  export class Agent { constructor(options?: { rejectUnauthorized?: boolean }); }
}`)
			writeReferenceSource(t, root, "src/agent.ts", `import { Agent } from "node:https";
const flag: boolean = Math.random() > 0.5;
export function createAgent(): Agent {
  `+test.body+`
  return new Agent();
}`)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("SEC-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func loadSecurityReferencePolicy(t *testing.T, id string) manifest.Policy {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "security")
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

func analyzeSecuritySource(t *testing.T, root string, declarations []map[string]any) model.Model {
	t.Helper()
	config, err := json.Marshal(map[string]any{"version": "1", "classifications": declarations})
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "classifications.json")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := cli.Run(context.Background(), []string{"analyze", "--classifications", configPath, root}, &stdout, &stderr); code != 0 {
		t.Fatalf("analyze source: exit=%d stderr=%q", code, stderr.String())
	}
	system, err := model.DecodeJSON(stdout.Bytes())
	if err != nil {
		t.Fatalf("decode analyzed System Model: %v", err)
	}
	return system
}

func securityFlowDebug(system model.Model) string {
	type summary struct {
		AuthorizationCalls []model.Edge `json:"authorization_calls"`
		Writes             []model.Node `json:"writes"`
		RelevantNodes      []model.Node `json:"relevant_nodes"`
		RelevantEdges      []model.Edge `json:"relevant_edges"`
	}
	out := summary{}
	authorizationCallIDs := map[string]bool{}
	writeCallIDs := map[string]bool{}
	for _, edge := range system.Edges {
		if edge.Kind != "calls" {
			continue
		}
		target := system.Nodes[edge.To]
		if target.Attributes["codepolicy"]["security_role"] == "authorization" {
			out.AuthorizationCalls = append(out.AuthorizationCalls, edge)
			if id, ok := edge.Attributes["go"]["ssa_operation_id"].(string); ok {
				authorizationCallIDs[id] = true
			}
		}
	}
	for _, fact := range system.Facts {
		if fact.Kind != "database.write" {
			continue
		}
		operation := system.Nodes[fact.Subject]
		out.Writes = append(out.Writes, operation)
		if id, ok := operation.Attributes["codepolicy"]["ssa_operation_id"].(string); ok {
			writeCallIDs[id] = true
		}
	}
	for _, node := range system.Nodes {
		kind, _ := node.Attributes["go"]["kind"].(string)
		if authorizationCallIDs[node.Name] || writeCallIDs[node.Name] || kind == "ssa.BinOp" || kind == "ssa.If" {
			out.RelevantNodes = append(out.RelevantNodes, node)
		}
	}
	for _, edge := range system.Edges {
		from, to := system.Nodes[edge.From], system.Nodes[edge.To]
		fromKind, _ := from.Attributes["go"]["kind"].(string)
		toKind, _ := to.Attributes["go"]["kind"].(string)
		if authorizationCallIDs[from.Name] || writeCallIDs[from.Name] || writeCallIDs[to.Name] ||
			fromKind == "ssa.BinOp" || fromKind == "ssa.If" || toKind == "ssa.BinOp" || toKind == "ssa.If" {
			out.RelevantEdges = append(out.RelevantEdges, edge)
		}
	}
	encoded, _ := json.Marshal(out)
	return string(encoded)
}

func assertSecurityResultEvidence(t *testing.T, result evaluator.Result) {
	t.Helper()
	findings := append(append([]evaluator.Finding(nil), result.Violations...), result.Unknowns...)
	if result.Status == evaluator.StatusPass && len(findings) != 0 {
		t.Fatalf("PASS result has findings: %#v", findings)
	}
	if result.Status != evaluator.StatusPass && len(findings) == 0 {
		t.Fatalf("%s result has no findings", result.Status)
	}
	for _, finding := range findings {
		if len(finding.Evidence) == 0 {
			t.Fatalf("finding has no evidence: %#v", finding)
		}
		hasSourceLocation := false
		for _, evidence := range finding.Evidence {
			if evidence.Location != nil && evidence.Location.Path != "" && evidence.Location.StartLine > 0 {
				hasSourceLocation = true
				break
			}
		}
		if !hasSourceLocation {
			t.Fatalf("finding has no source-location evidence: %#v", finding)
		}
	}
}

func TestSEC11FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-11")
	tests := []struct {
		name             string
		body             string
		validatorName    string
		classifyValidate bool
		want             string
	}{
		{
			name: "database access without tenant check fails",
			body: `func ReadTenant(db *sql.DB, ctx context.Context, tenantID string) error {
	_, err := db.QueryContext(ctx, "SELECT id FROM records WHERE tenant_id = ?", tenantID)
	return err
}`,
			want: evaluator.StatusFail,
		},
		{
			name: "validated tenant parameter passes",
			body: `func ValidateTenant(tenantID string) error { return nil }
func ReadTenant(db *sql.DB, ctx context.Context, tenantID string) error {
	if err := ValidateTenant(tenantID); err != nil { return err }
	_, err := db.QueryContext(ctx, "SELECT id FROM records WHERE tenant_id = ?", tenantID)
	return err
}`,
			validatorName:    "ValidateTenant",
			classifyValidate: true,
			want:             evaluator.StatusPass,
		},
		{
			name: "unclassified tenant check is unknown",
			body: `func CheckTenant(tenantID string) error { return nil }
func ReadTenant(db *sql.DB, ctx context.Context, tenantID string) error {
	if err := CheckTenant(tenantID); err != nil { return err }
	_, err := db.QueryContext(ctx, "SELECT id FROM records WHERE tenant_id = ?", tenantID)
	return err
}`,
			validatorName: "CheckTenant",
			want:          evaluator.StatusUnknown,
		},
		{
			name: "dynamic tenant validation dispatch is unknown",
			body: `func ReadTenant(db *sql.DB, ctx context.Context, validate func(string) error, tenantID string) error {
	if err := validate(tenantID); err != nil { return err }
	_, err := db.QueryContext(ctx, "SELECT id FROM records WHERE tenant_id = ?", tenantID)
	return err
}`,
			want: evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "tenant.go", "package app\nimport (\"context\"; \"database/sql\")\n"+test.body)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "ReadTenant", "path": "tenant.go"},
				"values":   map[string]string{"tenant_scope_required": "true"},
			}}
			if test.classifyValidate {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": test.validatorName, "path": "tenant.go"},
					"values":   map[string]string{"security_role": "tenant_validation"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-11 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC11FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-11")
	tests := []struct {
		name             string
		body             string
		validatorName    string
		classifyValidate bool
		want             string
	}{
		{
			name: "database access without tenant check fails",
			body: `export async function ReadTenant(client: Client, tenantId: string): Promise<void> {
	await client.query("SELECT id FROM records WHERE tenant_id = $1", [tenantId]);
}`,
			want: evaluator.StatusFail,
		},
		{
			name: "validated tenant parameter passes",
			body: `export function ValidateTenant(tenantId: string): void {}
export async function ReadTenant(client: Client, tenantId: string): Promise<void> {
	ValidateTenant(tenantId);
	await client.query("SELECT id FROM records WHERE tenant_id = $1", [tenantId]);
}`,
			validatorName:    "ValidateTenant",
			classifyValidate: true,
			want:             evaluator.StatusPass,
		},
		{
			name: "unclassified tenant check is unknown",
			body: `export function CheckTenant(tenantId: string): void {}
export async function ReadTenant(client: Client, tenantId: string): Promise<void> {
	CheckTenant(tenantId);
	await client.query("SELECT id FROM records WHERE tenant_id = $1", [tenantId]);
}`,
			validatorName: "CheckTenant",
			want:          evaluator.StatusUnknown,
		},
		{
			name: "dynamic tenant validation dispatch is unknown",
			body: `export async function ReadTenant(client: Client, validate: (tenantId: string) => void, tenantId: string): Promise<void> {
	validate(tenantId);
	await client.query("SELECT id FROM records WHERE tenant_id = $1", [tenantId]);
}`,
			want: evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "node_modules/pg/index.d.ts", `export class Client {
  query(sql: string, values?: unknown[]): Promise<void>;
}`)
			writeReferenceSource(t, root, "src/tenant.ts", "import { Client } from \"pg\";\n"+test.body)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "ReadTenant", "path": "src/tenant.ts"},
				"values":   map[string]string{"tenant_scope_required": "true"},
			}}
			if test.classifyValidate {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": test.validatorName, "path": "src/tenant.ts"},
					"values":   map[string]string{"security_role": "tenant_validation"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-11 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC10FromGoSource(t *testing.T) {
	policy := loadSecurityReferencePolicy(t, "SEC-10")
	tests := []struct {
		name       string
		body       string
		classified bool
		want       string
	}{
		{name: "no command operation passes", body: "func Run() {}\n", classified: true, want: evaluator.StatusPass},
		{name: "untrusted parameter passed to command fails", body: "func Run(input string) error {\ncmd := exec.Command(\"sh\", \"-c\", input)\nreturn cmd.Run()\n}\n", classified: true, want: evaluator.StatusFail},
		{name: "aliased parameter to command is unknown", body: "func Run(input string) error {\ncommand := input\ncmd := exec.Command(\"sh\", \"-c\", command)\nreturn cmd.Run()\n}\n", classified: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			source := "package app\nimport \"os/exec\"\n" + test.body
			writeReferenceSource(t, root, "command.go", source)
			var declarations []map[string]any
			if test.classified {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Run", "path": "command.go"},
					"values":   map[string]string{"untrusted_input": "true"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-10 from Go source = %s, want %s; result: %#v; flows: %s", result.Status, test.want, result, sec10FlowDebug(system))
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func TestSEC10FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	policy := loadSecurityReferencePolicy(t, "SEC-10")
	tests := []struct {
		name       string
		body       string
		classified bool
		want       string
	}{
		{name: "no command operation passes", body: "export function Run(): void {}\n", classified: true, want: evaluator.StatusPass},
		{name: "untrusted parameter passed to command fails", body: "export function Run(input: string): void { exec(input); }\n", classified: true, want: evaluator.StatusFail},
		{name: "aliased parameter to command is unknown", body: "export function Run(input: string): void { const command = input; exec(command); }\n", classified: true, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/command.ts", "import { exec } from \"node:child_process\";\n"+test.body)
			var declarations []map[string]any
			if test.classified {
				declarations = append(declarations, map[string]any{
					"selector": map[string]string{"kind": "function", "name": "Run", "path": "src/command.ts"},
					"values":   map[string]string{"untrusted_input": "true"},
				})
			}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("SEC-10 from TypeScript source = %s, want %s; result: %#v; flows: %s", result.Status, test.want, result, sec10FlowDebug(system))
			}
			if test.want != evaluator.StatusPass {
				assertSecurityResultEvidence(t, result)
			}
		})
	}
}

func sec10FlowDebug(system model.Model) string {
	type summary struct {
		Operations []model.Node `json:"operations"`
		Parameters []model.Node `json:"parameters"`
		Flows      []model.Edge `json:"flows"`
		FlowNodes  []model.Node `json:"flow_nodes"`
	}
	out := summary{}
	operationIDs := map[string]bool{}
	parameterIDs := map[string]bool{}
	for _, fact := range system.Facts {
		if fact.Kind == "process.exec" {
			operationIDs[fact.Subject] = true
			out.Operations = append(out.Operations, system.Nodes[fact.Subject])
		}
	}
	for _, node := range system.Nodes {
		goKind, _ := node.Attributes["go"]["value_kind"].(string)
		tsKind, _ := node.Attributes["typescript"]["value_kind"].(string)
		if goKind == "parameter" || tsKind == "parameter" {
			out.Parameters = append(out.Parameters, node)
			parameterIDs[node.ID] = true
		}
	}
	flowNodeIDs := map[string]bool{}
	for _, edge := range system.Edges {
		if edge.Kind != "flows_to" {
			continue
		}
		if operationIDs[edge.To] || parameterIDs[edge.From] || parameterIDs[edge.To] {
			out.Flows = append(out.Flows, edge)
			flowNodeIDs[edge.From] = true
			flowNodeIDs[edge.To] = true
		}
	}
	for id := range flowNodeIDs {
		if node, ok := system.Nodes[id]; ok {
			out.FlowNodes = append(out.FlowNodes, node)
		}
	}
	encoded, _ := json.Marshal(out)
	return string(encoded)
}
