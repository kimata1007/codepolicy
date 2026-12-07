package policies

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

func TestDOM01FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-01 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-01: %v", err)
	}
	tests := []struct {
		name, source, want string
	}{
		{name: "integer monetary arithmetic passes", source: "func Calculate(amount int64) int64 { return amount + 1 }", want: evaluator.StatusPass},
		{name: "floating-point monetary arithmetic fails", source: "func Calculate(amount float64) float64 { return amount * 1.1 }", want: evaluator.StatusFail},
		{name: "custom numeric type arithmetic is unknown", source: "type Money float64\nfunc Calculate(amount Money) Money { return amount + Money(0.01) }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/money/calc.go", "package money\n"+test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "Calculate", "path": "internal/money/calc.go"},
				"values":   map[string]string{"monetary_calculation": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-01 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM01FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-01" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-01 policy is missing")
	}
	tests := []struct{ name, source, want string }{
		{name: "bigint monetary arithmetic passes", source: "export function calculate(amount: bigint): bigint { return amount + 1n; }", want: evaluator.StatusPass},
		{name: "number monetary arithmetic fails", source: "export function calculate(amount: number): number { return amount * 1.1; }", want: evaluator.StatusFail},
		{name: "unary number monetary arithmetic fails", source: "export function calculate(amount: number): number { return -amount; }", want: evaluator.StatusFail},
		{name: "any monetary arithmetic is unknown", source: "export function calculate(amount: any): any { return amount * 2; }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/money.ts", test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "function", "name": "calculate", "path": "src/money.ts"},
				"values":   map[string]string{"monetary_calculation": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-01 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM02FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-02" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-02 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-02: %v", err)
	}
	tests := []struct{ name, source, allowedMethods, want string }{
		{name: "designated state method passes", source: "type Account struct { balance int64 }\nfunc (a *Account) SetBalance(value int64) { a.balance = value }", allowedMethods: "SetBalance", want: evaluator.StatusPass},
		{name: "state write outside designated method fails", source: "type Account struct { balance int64 }\nfunc (a *Account) Reset() { a.balance = 0 }", allowedMethods: "SetBalance", want: evaluator.StatusFail},
		{name: "missing designated method configuration is unknown", source: "type Account struct { balance int64 }\nfunc (a *Account) Update(value int64) { a.balance = value }", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/domain/account.go", "package domain\n"+test.source+"\n")
			values := map[string]string{"domain_state_type": "true"}
			if test.allowedMethods != "" {
				values["domain_state_change_methods"] = test.allowedMethods
			}
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "type", "name": "Account", "path": "internal/domain/account.go"},
				"values":   values,
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-02 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM02FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-02" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-02 policy is missing")
	}
	tests := []struct{ name, method, allowedMethods, want string }{
		{name: "designated TypeScript state method passes", method: "setBalance", allowedMethods: "setBalance", want: evaluator.StatusPass},
		{name: "state write outside designated TypeScript method fails", method: "reset", allowedMethods: "setBalance", want: evaluator.StatusFail},
		{name: "missing TypeScript method configuration is unknown", method: "update", want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/account.ts", `export class Account {
  private balance = 0;
  `+test.method+`(value: number): void { this.balance = value; }
}
`)
			values := map[string]string{"domain_state_type": "true"}
			if test.allowedMethods != "" {
				values["domain_state_change_methods"] = test.allowedMethods
			}
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "type", "name": "Account", "path": "src/account.ts"},
				"values":   values,
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-02 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM03FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-03" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-03 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-03: %v", err)
	}
	tests := []struct{ name, source, want string }{
		{
			name:   "successful error validation dominates state update",
			source: "package domain\nimport \"errors\"\ntype Account struct { balance int64 }\nfunc (a *Account) Validate(value int64) error { if value < 0 { return errors.New(\"negative\") }; return nil }\nfunc (a *Account) SetBalance(value int64) error { if err := a.Validate(value); err != nil { return err }; a.balance = value; return nil }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "state update without validation fails",
			source: "package domain\ntype Account struct { balance int64 }\nfunc (a *Account) SetBalance(value int64) error { a.balance = value; return nil }",
			want:   evaluator.StatusFail,
		},
		{
			name:   "boolean validation success is unknown",
			source: "package domain\nimport \"errors\"\ntype Account struct { balance int64 }\nfunc (a *Account) Validate(value int64) bool { return value >= 0 }\nfunc (a *Account) SetBalance(value int64) error { if !a.Validate(value) { return errors.New(\"negative\") }; a.balance = value; return nil }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/domain/account.go", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "type", "name": "Account", "path": "internal/domain/account.go"},
				"values": map[string]string{
					"domain_state_type":               "true",
					"domain_state_change_methods":     "SetBalance",
					"domain_state_validation_methods": "Validate",
				},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				var rawEvalError error
				if result.Status == evaluator.StatusError {
					rawEvalError = rawDOM03EvaluationError(t, policy, system)
				}
				t.Logf("DOM-03 graph: %s", summarizeDOM03Graph(system))
				t.Fatalf("DOM-03 from source = %s, want %s; result: %#v; raw Rego evaluation error: %v", result.Status, test.want, result, rawEvalError)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func rawDOM03EvaluationError(t *testing.T, policy manifest.Policy, system model.Model) error {
	t.Helper()
	encoded, err := model.CanonicalJSON(system)
	if err != nil {
		return err
	}
	var input map[string]any
	if err := json.Unmarshal(encoded, &input); err != nil {
		return err
	}
	prepared, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Input(input),
		rego.Capabilities(ast.CapabilitiesForThisVersion()),
	).PrepareForEval(context.Background())
	if err != nil {
		return err
	}
	_, err = prepared.Eval(context.Background())
	return err
}

func summarizeDOM03Graph(system model.Model) string {
	var lines []string
	for _, edge := range system.Edges {
		dataKind := edge.Attributes["go"]["data_flow_kind"]
		condition := edge.Attributes["go"]["control_flow_condition"]
		controlKind := edge.Attributes["go"]["control_flow_kind"]
		if edge.Kind != "calls" && edge.Kind != "control_flow_dominates" && dataKind == nil && condition == nil && controlKind == nil {
			continue
		}
		from, to := system.Nodes[edge.From], system.Nodes[edge.To]
		lines = append(lines, fmt.Sprintf("%s %s(%s) -> %s(%s) data=%v cond=%v branch=%v ssa=%v", edge.Kind, from.Kind, from.Name, to.Kind, to.Name, dataKind, condition, controlKind, edge.Attributes["go"]["ssa_operation_id"]))
	}
	return strings.Join(lines, "; ")
}

func TestDOM04FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-04" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-04 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-04: %v", err)
	}
	tests := []struct{ name, source, want string }{
		{
			name:   "successful idempotency check dominates payment state update",
			source: "package payment\nimport \"errors\"\ntype Service struct { charged bool }\nfunc (s *Service) CheckIdempotency(key string) error { if key == \"\" { return errors.New(\"missing key\") }; return nil }\nfunc (s *Service) Charge(key string) error { if err := s.CheckIdempotency(key); err != nil { return err }; s.charged = true; return nil }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "payment state update without idempotency check fails",
			source: "package payment\ntype Service struct { charged bool }\nfunc (s *Service) Charge(key string) error { s.charged = true; return nil }",
			want:   evaluator.StatusFail,
		},
		{
			name:   "boolean idempotency check has unknown success semantics",
			source: "package payment\nimport \"errors\"\ntype Service struct { charged bool }\nfunc (s *Service) CheckIdempotency(key string) bool { return key != \"\" }\nfunc (s *Service) Charge(key string) error { if !s.CheckIdempotency(key) { return errors.New(\"duplicate\") }; s.charged = true; return nil }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/payment/service.go", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "method", "name": "Charge", "path": "internal/payment/service.go"},
				"values": map[string]string{
					"payment_operation":         "true",
					"idempotency_check_methods": "CheckIdempotency",
				},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-04 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM05FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-05" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-05 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-05: %v", err)
	}
	tests := []struct{ name, source, want string }{
		{
			name:   "transaction handle covers transfer database write",
			source: "package payment\nimport (\"context\"; \"database/sql\")\ntype Service struct{}\nfunc (s *Service) Transfer(ctx context.Context, db *sql.DB) error { tx, err := db.BeginTx(ctx, nil); if err != nil { return err }; defer tx.Rollback(); if _, err := tx.ExecContext(ctx, \"UPDATE accounts SET balance = balance - 1\"); err != nil { return err }; return tx.Commit() }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "direct database write fails transfer transaction requirement",
			source: "package payment\nimport (\"context\"; \"database/sql\")\ntype Service struct{}\nfunc (s *Service) Transfer(ctx context.Context, db *sql.DB) error { _, err := db.ExecContext(ctx, \"UPDATE accounts SET balance = balance - 1\"); return err }",
			want:   evaluator.StatusFail,
		},
		{
			name:   "transaction handle passed from caller is unknown",
			source: "package payment\nimport (\"context\"; \"database/sql\")\ntype Service struct{}\nfunc (s *Service) Transfer(ctx context.Context, tx *sql.Tx) error { _, err := tx.ExecContext(ctx, \"UPDATE accounts SET balance = balance - 1\"); return err }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/payment/service.go", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "method", "name": "Transfer", "path": "internal/payment/service.go"},
				"values":   map[string]string{"transfer_operation": "true"},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-05 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM05FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-05" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-05 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-05: %v", err)
	}
	tests := []struct{ name, source, want string }{
		{name: "same connection transaction covers transfer write", source: `import { Pool } from "pg";
export class TransferService { async transfer(pool: Pool): Promise<void> { const client=await pool.connect(); await client.query("BEGIN"); await client.query("UPDATE accounts SET balance = balance - 1"); await client.query("COMMIT"); client.release(); } }`, want: evaluator.StatusPass},
		{name: "direct pool write fails transfer transaction requirement", source: `import { Pool } from "pg";
export class TransferService { async transfer(pool: Pool): Promise<void> { await pool.query("UPDATE accounts SET balance = balance - 1"); } }`, want: evaluator.StatusFail},
		{name: "pool connection write without transaction is unknown", source: `import { Pool } from "pg";
export class TransferService { async transfer(pool: Pool): Promise<void> { const client=await pool.connect(); await client.query("UPDATE accounts SET balance = balance - 1"); } }`, want: evaluator.StatusUnknown},
		{name: "write before transaction begin is unknown", source: `import { Pool } from "pg";
export class TransferService { async transfer(pool: Pool): Promise<void> { const client=await pool.connect(); await client.query("UPDATE accounts SET balance = balance - 1"); await client.query("BEGIN"); await client.query("COMMIT"); } }`, want: evaluator.StatusUnknown},
		{name: "caller supplied transaction connection is unknown", source: `import { PoolClient } from "pg";
export class TransferService { async transfer(client: PoolClient): Promise<void> { await client.query("UPDATE accounts SET balance = balance - 1"); } }`, want: evaluator.StatusUnknown},
	}
	moduleDecl := `declare module "pg" { export interface PoolClient { query(sql:string):Promise<unknown>; release():void; } export class Pool { query(sql:string):Promise<unknown>; connect():Promise<PoolClient>; } }`
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", moduleDecl)
			writeReferenceSource(t, root, "src/transfer.ts", test.source)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "transfer", "path": "src/transfer.ts"}, "values": map[string]string{"transfer_operation": "true"}}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-05 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM06FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-06" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-06 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-06: %v", err)
	}
	tests := []struct{ name, source, want string }{
		{
			name:   "successful inventory check dominates order confirmation",
			source: "package orders\nimport \"errors\"\ntype Order struct { confirmed bool }\nfunc (o *Order) CheckInventory(sku string) error { if sku == \"\" { return errors.New(\"missing sku\") }; return nil }\nfunc (o *Order) ConfirmOrder(sku string) error { if err := o.CheckInventory(sku); err != nil { return err }; o.confirmed = true; return nil }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "order confirmation without inventory check fails",
			source: "package orders\ntype Order struct { confirmed bool }\nfunc (o *Order) ConfirmOrder(sku string) error { o.confirmed = true; return nil }",
			want:   evaluator.StatusFail,
		},
		{
			name:   "boolean inventory check has unknown success semantics",
			source: "package orders\nimport \"errors\"\ntype Order struct { confirmed bool }\nfunc (o *Order) CheckInventory(sku string) bool { return sku != \"\" }\nfunc (o *Order) ConfirmOrder(sku string) error { if !o.CheckInventory(sku) { return errors.New(\"out of stock\") }; o.confirmed = true; return nil }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/orders/order.go", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "method", "name": "ConfirmOrder", "path": "internal/orders/order.go"},
				"values": map[string]string{
					"order_confirmation":      "true",
					"inventory_check_methods": "CheckInventory",
				},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-06 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-06" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-06 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-06: %v", err)
	}
	tests := []struct{ name, source, checkMethods, want string }{
		{name: "successful boolean inventory guard dominates confirmation", source: `export class Order { private confirmed=false; private checkInventory(sku:string):boolean { return sku.length > 0; } confirmOrder(sku:string):boolean { if (!this.checkInventory(sku)) return false; this.confirmed=true; return true; } }`, checkMethods: "checkInventory", want: evaluator.StatusPass},
		{name: "confirmation without inventory check fails", source: `export class Order { private confirmed=false; confirmOrder(sku:string):boolean { this.confirmed=true; return true; } }`, checkMethods: "checkInventory", want: evaluator.StatusFail},
		{name: "inventory check without a guard is unknown", source: `export class Order { private confirmed=false; private checkInventory(sku:string):boolean { return sku.length > 0; } confirmOrder(sku:string):boolean { this.checkInventory(sku); this.confirmed=true; return true; } }`, checkMethods: "checkInventory", want: evaluator.StatusUnknown},
		{name: "missing inventory method configuration is unknown", source: `export class Order { private confirmed=false; confirmOrder(sku:string):boolean { this.confirmed=true; return true; } }`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/order.ts", test.source+"\n")
			values := map[string]string{"order_confirmation": "true"}
			if test.checkMethods != "" {
				values["inventory_check_methods"] = test.checkMethods
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "confirmOrder", "path": "src/order.ts"}, "values": values}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM07FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-07" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-07 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-07: %v", err)
	}
	tests := []struct{ name, source, want string }{
		{
			name:   "successful approval dominates refund state change",
			source: "package billing\nimport \"errors\"\ntype Refund struct { approved bool; refunded bool }\nfunc (r *Refund) Approve() error { if !r.approved { return errors.New(\"not approved\") }; return nil }\nfunc (r *Refund) RefundPayment() error { if err := r.Approve(); err != nil { return err }; r.refunded = true; return nil }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "refund without approval fails",
			source: "package billing\ntype Refund struct { refunded bool }\nfunc (r *Refund) RefundPayment() error { r.refunded = true; return nil }",
			want:   evaluator.StatusFail,
		},
		{
			name:   "boolean approval has unknown success semantics",
			source: "package billing\nimport \"errors\"\ntype Refund struct { refunded bool }\nfunc (r *Refund) Approve() bool { return true }\nfunc (r *Refund) RefundPayment() error { if !r.Approve() { return errors.New(\"not approved\") }; r.refunded = true; return nil }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/billing/refund.go", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "method", "name": "RefundPayment", "path": "internal/billing/refund.go"},
				"values": map[string]string{
					"refund_operation":        "true",
					"refund_approval_methods": "Approve",
				},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-07 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM07FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-07" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-07 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-07: %v", err)
	}
	tests := []struct{ name, source, approvalMethods, want string }{
		{name: "successful boolean approval dominates refund", source: `export class Refund { private refunded=false; private isApproved():boolean { return true; } refundPayment():boolean { if (!this.isApproved()) return false; this.refunded=true; return true; } }`, approvalMethods: "isApproved", want: evaluator.StatusPass},
		{name: "refund without approval fails", source: `export class Refund { private refunded=false; refundPayment():boolean { this.refunded=true; return true; } }`, approvalMethods: "isApproved", want: evaluator.StatusFail},
		{name: "approval call without a guard is unknown", source: `export class Refund { private refunded=false; private isApproved():boolean { return true; } refundPayment():boolean { this.isApproved(); this.refunded=true; return true; } }`, approvalMethods: "isApproved", want: evaluator.StatusUnknown},
		{name: "missing approval configuration is unknown", source: `export class Refund { private refunded=false; refundPayment():boolean { this.refunded=true; return true; } }`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/refund.ts", test.source+"\n")
			values := map[string]string{"refund_operation": "true"}
			if test.approvalMethods != "" {
				values["refund_approval_methods"] = test.approvalMethods
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "refundPayment", "path": "src/refund.ts"}, "values": values}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-07 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM08FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-08" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-08 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-08: %v", err)
	}
	tests := []struct{ name, source, want string }{
		{
			name:   "successful audit dominates critical operation",
			source: "package billing\nimport \"errors\"\ntype Payment struct { captured bool }\nfunc (p *Payment) Audit() error { if p == nil { return errors.New(\"missing payment\") }; return nil }\nfunc (p *Payment) CapturePayment() error { if err := p.Audit(); err != nil { return err }; p.captured = true; return nil }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "critical operation without audit fails",
			source: "package billing\ntype Payment struct { captured bool }\nfunc (p *Payment) CapturePayment() error { p.captured = true; return nil }",
			want:   evaluator.StatusFail,
		},
		{
			name:   "boolean audit has unknown success semantics",
			source: "package billing\nimport \"errors\"\ntype Payment struct { captured bool }\nfunc (p *Payment) Audit() bool { return true }\nfunc (p *Payment) CapturePayment() error { if !p.Audit() { return errors.New(\"audit failed\") }; p.captured = true; return nil }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/billing/payment.go", test.source)
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "method", "name": "CapturePayment", "path": "internal/billing/payment.go"},
				"values": map[string]string{
					"critical_business_operation": "true",
					"audit_methods":               "Audit",
				},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-08 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM08FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-08" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-08 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-08: %v", err)
	}
	tests := []struct{ name, source, auditMethods, want string }{
		{name: "successful boolean audit dominates critical operation", source: `export class Payment { private captured=false; private audit():boolean { return true; } capturePayment():boolean { if (!this.audit()) return false; this.captured=true; return true; } }`, auditMethods: "audit", want: evaluator.StatusPass},
		{name: "critical operation without audit fails", source: `export class Payment { private captured=false; capturePayment():boolean { this.captured=true; return true; } }`, auditMethods: "audit", want: evaluator.StatusFail},
		{name: "audit call without a guard is unknown", source: `export class Payment { private captured=false; private audit():boolean { return true; } capturePayment():boolean { this.audit(); this.captured=true; return true; } }`, auditMethods: "audit", want: evaluator.StatusUnknown},
		{name: "missing audit configuration is unknown", source: `export class Payment { private captured=false; capturePayment():boolean { this.captured=true; return true; } }`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/payment.ts", test.source+"\n")
			values := map[string]string{"critical_business_operation": "true"}
			if test.auditMethods != "" {
				values["audit_methods"] = test.auditMethods
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "method", "name": "capturePayment", "path": "src/payment.ts"}, "values": values}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-08 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM09FromGoSource(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-09" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-09 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-09: %v", err)
	}
	tests := []struct {
		name, source, factoryMethods, want string
	}{
		{
			name:           "designated factory owns object construction",
			source:         "package domain\ntype Refund struct { Amount int }\nfunc NewRefund() *Refund { return &Refund{} }\nfunc Process() { _ = NewRefund() }",
			factoryMethods: "example.test/app/internal/domain.NewRefund",
			want:           evaluator.StatusPass,
		},
		{
			name:           "direct construction outside the factory fails",
			source:         "package domain\ntype Refund struct { Amount int }\nfunc NewRefund() *Refund { return &Refund{} }\nfunc Process() { _ = &Refund{} }",
			factoryMethods: "example.test/app/internal/domain.NewRefund",
			want:           evaluator.StatusFail,
		},
		{
			name:   "missing factory declaration is unknown",
			source: "package domain\ntype Refund struct { Amount int }\nfunc Process() { _ = &Refund{} }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/domain/refund.go", test.source)
			values := map[string]string{"domain_object_type": "true"}
			if test.factoryMethods != "" {
				values["domain_object_factory_methods"] = test.factoryMethods
			}
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "type", "name": "Refund", "path": "internal/domain/refund.go"},
				"values":   values,
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-09 from source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM09FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-09" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-09 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-09: %v", err)
	}
	tests := []struct{ name, source, factoryMethods, want string }{
		{name: "designated factory owns object construction", source: `export class Refund { constructor(public amount:number) {} static create(amount:number): Refund { return new Refund(amount); } } export function process(): Refund { return Refund.create(100); }`, factoryMethods: "create", want: evaluator.StatusPass},
		{name: "direct construction outside factory fails", source: `export class Refund { constructor(public amount:number) {} static create(amount:number): Refund { return new Refund(amount); } } export function process(): Refund { return new Refund(100); }`, factoryMethods: "create", want: evaluator.StatusFail},
		{name: "same named top-level function is not a factory", source: `export class Refund { constructor(public amount:number) {} } export function create(): Refund { return new Refund(100); }`, factoryMethods: "create", want: evaluator.StatusFail},
		{name: "instance method is not a designated static factory", source: `export class Refund { constructor(public amount:number) {} create(): Refund { return new Refund(100); } }`, factoryMethods: "create", want: evaluator.StatusFail},
		{name: "missing factory declaration is unknown", source: `export class Refund { constructor(public amount:number) {} } export function process(): Refund { return new Refund(100); }`, want: evaluator.StatusUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/refund.ts", test.source+"\n")
			values := map[string]string{"domain_object_type": "true"}
			if test.factoryMethods != "" {
				values["domain_object_factory_methods"] = test.factoryMethods
			}
			declarations := []map[string]any{{"selector": map[string]string{"kind": "type", "name": "Refund", "path": "src/refund.ts"}, "values": values}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-09 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-03" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-03 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-03: %v", err)
	}
	tests := []struct {
		name, source, want string
	}{
		{
			name:   "successful boolean validation dominates state update",
			source: "export class Account { private balance = 0; private validateBalance(value: number): boolean { return value >= 0; } setBalance(value: number): boolean { if (!this.validateBalance(value)) return false; this.balance = value; return true; } }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "state update without validation fails",
			source: "export class Account { private balance = 0; setBalance(value: number): boolean { this.balance = value; return true; } }",
			want:   evaluator.StatusFail,
		},
		{
			name:   "validation call without recognized guard is unknown",
			source: "export class Account { private balance = 0; private validateBalance(value: number): boolean { return value >= 0; } setBalance(value: number): boolean { this.validateBalance(value); this.balance = value; return true; } }",
			want:   evaluator.StatusUnknown,
		},
		{
			name:   "direct boolean success branch dominates state update",
			source: "export class Account { private balance = 0; private validateBalance(value: number): boolean { return value >= 0; } setBalance(value: number): boolean { if (this.validateBalance(value)) { this.balance = value; return true; } return false; } }",
			want:   evaluator.StatusPass,
		},
		{
			name:   "validation in unrelated branch does not dominate state update",
			source: "export class Account { private balance = 0; private validateBalance(value: number): boolean { return value >= 0; } setBalance(value: number, enforce: boolean): boolean { if (enforce && this.validateBalance(value)) return true; this.balance = value; return true; } }",
			want:   evaluator.StatusUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/account.ts", test.source+"\n")
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "type", "name": "Account", "path": "src/account.ts"},
				"values": map[string]string{
					"domain_state_type":               "true",
					"domain_state_change_methods":     "setBalance",
					"domain_state_validation_methods": "validateBalance",
				},
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}

func TestDOM04FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "domain")
	policies, err := manifest.LoadDirectory(policyDir)
	if err != nil {
		t.Fatalf("LoadDirectory() error = %v", err)
	}
	var policy manifest.Policy
	for _, candidate := range policies {
		if candidate.Manifest.ID == "DOM-04" {
			policy = candidate
		}
	}
	if policy.Manifest.ID == "" {
		t.Fatal("DOM-04 policy is missing")
	}
	if _, err := rego.New(rego.Query(policy.Manifest.Query), rego.Module(policy.Path, policy.Module), rego.Capabilities(ast.CapabilitiesForThisVersion())).PrepareForEval(context.Background()); err != nil {
		t.Fatalf("compile DOM-04: %v", err)
	}
	tests := []struct {
		name, source, checkMethods, want string
	}{
		{
			name:         "successful boolean idempotency guard dominates payment state update",
			source:       "export class Payment { private charged = false; private isIdempotent(key: string): boolean { return key.length > 0; } charge(key: string): boolean { if (!this.isIdempotent(key)) return false; this.charged = true; return true; } }",
			checkMethods: "isIdempotent",
			want:         evaluator.StatusPass,
		},
		{
			name:         "payment state update without idempotency check fails",
			source:       "export class Payment { private charged = false; charge(key: string): boolean { this.charged = true; return true; } }",
			checkMethods: "isIdempotent",
			want:         evaluator.StatusFail,
		},
		{
			name:         "boolean idempotency call without a guard is unknown",
			source:       "export class Payment { private charged = false; private isIdempotent(key: string): boolean { return key.length > 0; } charge(key: string): boolean { this.isIdempotent(key); this.charged = true; return true; } }",
			checkMethods: "isIdempotent",
			want:         evaluator.StatusUnknown,
		},
		{
			name:   "missing idempotency method configuration is unknown",
			source: "export class Payment { private charged = false; charge(key: string): boolean { this.charged = true; return true; } }",
			want:   evaluator.StatusUnknown,
		},
		{
			name:         "direct boolean success branch dominates payment state update",
			source:       "export class Payment { private charged = false; private isIdempotent(key: string): boolean { return key.length > 0; } charge(key: string): boolean { if (this.isIdempotent(key)) { this.charged = true; return true; } return false; } }",
			checkMethods: "isIdempotent",
			want:         evaluator.StatusPass,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/payment.ts", test.source+"\n")
			values := map[string]string{"payment_operation": "true"}
			if test.checkMethods != "" {
				values["idempotency_check_methods"] = test.checkMethods
			}
			declarations := []map[string]any{{
				"selector": map[string]string{"kind": "method", "name": "charge", "path": "src/payment.ts"},
				"values":   values,
			}}
			system := analyzeSecuritySource(t, root, declarations)
			result := evaluator.EvaluateWithLimits(context.Background(), policy, system, evaluator.DefaultLimits())
			if result.Status != test.want {
				t.Fatalf("DOM-04 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			assertSecurityResultEvidence(t, result)
		})
	}
}
