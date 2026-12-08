package policies

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kimata1007/codepolicy/internal/evaluator"
	"github.com/kimata1007/codepolicy/internal/manifest"
)

func TestDB01FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-01")
	for _, test := range []struct {
		name, source, want string
	}{
		{"write in transaction", `package store
import "database/sql"
func Update(db *sql.DB) { tx, err := db.Begin(); if err != nil { return }; _, _ = tx.Exec("UPDATE users SET active = TRUE"); _ = tx.Commit() }`, evaluator.StatusPass},
		{"write through database handle", `package store
import "database/sql"
func Update(db *sql.DB) { _, _ = db.Exec("UPDATE users SET active = TRUE") }`, evaluator.StatusFail},
		{"write bypasses transaction in same function", `package store
import "database/sql"
func Update(db *sql.DB) { tx, _ := db.Begin(); _, _ = tx.Exec("UPDATE users SET active = TRUE"); _, _ = db.Exec("UPDATE accounts SET active = TRUE") }`, evaluator.StatusFail},
		{"transaction passed from caller", `package store
import "database/sql"
func Update(tx *sql.Tx) { _, _ = tx.Exec("UPDATE users SET active = TRUE") }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/store/store.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-01 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB01FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-01")
	for _, test := range []struct {
		name, source, want string
	}{
		{"write in transaction", `import { Client } from 'pg'; export async function update(client: Client): Promise<void> { await client.query('BEGIN'); await client.query('UPDATE users SET active = TRUE'); await client.query('COMMIT'); }`, evaluator.StatusPass},
		{"write through pool", `import { Pool } from 'pg'; export async function update(pool: Pool): Promise<void> { await pool.query('UPDATE users SET active = TRUE'); }`, evaluator.StatusFail},
		{"client transaction context is unresolved", `import { Client } from 'pg'; export async function update(client: Client): Promise<void> { await client.query('UPDATE users SET active = TRUE'); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Client { query(sql: string): Promise<unknown> }; export class Pool { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-01 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB02FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-02")
	for _, test := range []struct {
		name, source, want string
	}{
		{"writes share one transaction", `package store
import "database/sql"
func Update(db *sql.DB) { tx, err := db.Begin(); if err != nil { return }; _, _ = tx.Exec("UPDATE users SET active = TRUE"); _, _ = tx.Exec("UPDATE accounts SET active = TRUE"); _ = tx.Commit() }`, evaluator.StatusPass},
		{"one write bypasses the transaction", `package store
import "database/sql"
func Update(db *sql.DB) { tx, _ := db.Begin(); _, _ = tx.Exec("UPDATE users SET active = TRUE"); _, _ = db.Exec("UPDATE accounts SET active = TRUE") }`, evaluator.StatusFail},
		{"transaction handle is passed from caller", `package store
import "database/sql"
func Update(tx *sql.Tx) { _, _ = tx.Exec("UPDATE users SET active = TRUE"); _, _ = tx.Exec("UPDATE accounts SET active = TRUE") }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/store/store.go", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-02 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB02FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-02")
	for _, test := range []struct {
		name, source, want string
	}{
		{"writes share one transaction", `import { Client } from 'pg'; export async function update(client: Client): Promise<void> { await client.query('BEGIN'); await client.query('UPDATE users SET active = TRUE'); await client.query('UPDATE accounts SET active = TRUE'); await client.query('COMMIT'); }`, evaluator.StatusPass},
		{"writes use different transactions", `import { Client } from 'pg'; export async function update(first: Client, second: Client): Promise<void> { await first.query('BEGIN'); await second.query('BEGIN'); await first.query('UPDATE users SET active = TRUE'); await second.query('UPDATE accounts SET active = TRUE'); }`, evaluator.StatusFail},
		{"client transaction context is unresolved", `import { Client } from 'pg'; export async function update(client: Client): Promise<void> { await client.query('UPDATE users SET active = TRUE'); await client.query('UPDATE accounts SET active = TRUE'); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Client { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", test.source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-02 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB03FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-03")
	for _, test := range []struct {
		name, source, want string
	}{
		{"rollback on update error", `func Update(db *sql.DB) error { tx, err := db.Begin(); if err != nil { return err }; _, err = tx.Exec("UPDATE users SET active = TRUE"); if err != nil { _ = tx.Rollback(); return err }; return tx.Commit() }`, evaluator.StatusPass},
		{"missing rollback on update error", `func Update(db *sql.DB) error { tx, err := db.Begin(); if err != nil { return err }; _, err = tx.Exec("UPDATE users SET active = TRUE"); if err != nil { return err }; return tx.Commit() }`, evaluator.StatusFail},
		{"rollback on only one update error branch", `func Update(db *sql.DB, retry bool) error { tx, err := db.Begin(); if err != nil { return err }; _, err = tx.Exec("UPDATE users SET active = TRUE"); if err != nil { if retry { _ = tx.Rollback(); return err }; return err }; return tx.Commit() }`, evaluator.StatusFail},
		{"write in an asynchronous closure is unresolved", `func Update(db *sql.DB) error { tx, err := db.Begin(); if err != nil { return err }; go func() { _, _ = tx.Exec("UPDATE users SET active = TRUE") }(); return tx.Commit() }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport \"database/sql\"\n"+test.source+"\n")
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-03 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB03FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-03")
	for _, test := range []struct {
		name, body, want string
	}{
		{"rollback in direct catch", `await client.query('BEGIN'); try { await client.query('UPDATE users SET active = TRUE'); } catch (error) { await client.query('ROLLBACK'); throw error; } await client.query('COMMIT');`, evaluator.StatusPass},
		{"conditional rollback is not sufficient", `await client.query('BEGIN'); try { await client.query('UPDATE users SET active = TRUE'); } catch (error) { if (shouldRollback) await client.query('ROLLBACK'); throw error; } await client.query('COMMIT');`, evaluator.StatusFail},
		{"missing rollback in direct catch", `await client.query('BEGIN'); try { await client.query('UPDATE users SET active = TRUE'); } catch (error) { throw error; } await client.query('COMMIT');`, evaluator.StatusFail},
		{"unmodeled rejected promise path", `await client.query('BEGIN'); await client.query('UPDATE users SET active = TRUE'); await client.query('COMMIT');`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Client { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", "import { Client } from 'pg'; export async function Update(client: Client): Promise<void> { "+test.body+" }")
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-03 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB04FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-04")
	for _, test := range []struct {
		name, source, want string
	}{
		{"commit before return", `func Update(db *sql.DB) error { tx, err := db.Begin(); if err != nil { return err }; return tx.Commit() }`, evaluator.StatusPass},
		{"return without transaction outcome", `func Update(db *sql.DB) error { tx, err := db.Begin(); if err != nil { return err }; _, _ = tx.Exec("UPDATE users SET active = TRUE"); return nil }`, evaluator.StatusFail},
		{"one successful branch omits outcome", `func Update(db *sql.DB, stop bool) error { tx, err := db.Begin(); if err != nil { return err }; _, _ = tx.Exec("UPDATE users SET active = TRUE"); if stop { return nil }; return tx.Commit() }`, evaluator.StatusFail},
		{"transaction outcome delegated to helper", `func finish(tx *sql.Tx) error { return tx.Commit() }; func Update(db *sql.DB) error { tx, err := db.Begin(); if err != nil { return err }; return finish(tx) }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport \"database/sql\"\n"+test.source+"\n")
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-04 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB04FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-04")
	for _, test := range []struct {
		name, body, want string
	}{
		{"commit before return", `await client.query('BEGIN'); await client.query('COMMIT');`, evaluator.StatusPass},
		{"return without transaction outcome", `await client.query('BEGIN'); return;`, evaluator.StatusFail},
		{"branch exits without outcome", `await client.query('BEGIN'); if (stop) return; await client.query('COMMIT');`, evaluator.StatusFail},
		{"transaction outcome delegated to helper", `await client.query('BEGIN'); await finish(client);`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Client { query(sql: string): Promise<unknown> } }`)
			source := "import { Client } from 'pg'; async function finish(client: Client): Promise<void> { await client.query('COMMIT'); } export async function Update(client: Client, stop = false): Promise<void> { " + test.body + " }"
			writeReferenceSource(t, root, "src/store.ts", source)
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-04 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB05FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-05")
	for _, test := range []struct {
		name, body, want string
	}{
		{"request after commit", `tx, _ := db.Begin(); _ = tx.Commit(); _, _ = http.Get("https://service.example/items")`, evaluator.StatusPass},
		{"request before commit", `tx, _ := db.Begin(); _, _ = http.Get("https://service.example/items"); _ = tx.Commit()`, evaluator.StatusFail},
		{"incomplete analysis", `tx, _ := db.Begin(); _, _ = http.Get("https://service.example/items"); var invalid int = "not an integer"; _ = tx.Commit(); _ = invalid`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport (\"database/sql\"; \"net/http\")\nfunc Update(db *sql.DB) { "+test.body+" }\n")
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-05 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want == evaluator.StatusFail {
				if len(result.Violations) != 1 || len(result.Violations[0].Evidence) == 0 || len(result.Violations[0].Related) == 0 {
					t.Fatalf("DB-05 Go violation is missing source evidence or transaction link: %#v", result.Violations)
				}
			}
		})
	}
}

func TestDB05FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-05")
	for _, test := range []struct {
		name, body, want string
	}{
		{"request after commit", `await client.query('BEGIN'); await client.query('COMMIT'); await fetch('https://service.example/items');`, evaluator.StatusPass},
		{"request before commit", `await client.query('BEGIN'); await fetch('https://service.example/items'); await client.query('COMMIT');`, evaluator.StatusFail},
		{"unsupported exception CFG", `await client.query('BEGIN'); try { await fetch('https://service.example/items'); } catch (error) { throw error; } await client.query('COMMIT');`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Client { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", "import { Client } from 'pg'; export async function Update(client: Client): Promise<void> { "+test.body+" }")
			result := evaluateArchitectureSource(t, policy, root, nil)
			if result.Status != test.want {
				t.Fatalf("DB-05 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
			if test.want == evaluator.StatusFail {
				if len(result.Violations) != 1 || len(result.Violations[0].Evidence) == 0 || len(result.Violations[0].Related) == 0 {
					t.Fatalf("DB-05 TypeScript violation is missing source evidence or transaction link: %#v", result.Violations)
				}
			}
		})
	}
}

func TestDB06FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-06")
	for _, test := range []struct {
		name, function, role, want string
	}{
		{"repository owns database access", `func Read(db *sql.DB) { _ = db.QueryRow("SELECT 1") }`, "repository", evaluator.StatusPass},
		{"service accesses database directly", `func Update(db *sql.DB) { _, _ = db.Exec("UPDATE users SET active = TRUE") }`, "service", evaluator.StatusFail},
		{"database owner is unclassified", `func Read(db *sql.DB) { _ = db.QueryRow("SELECT 1") }`, "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport \"database/sql\"\n"+test.function+"\n")
			var declarations []map[string]any
			if test.role != "" {
				name := "Read"
				if test.role == "service" {
					name = "Update"
				}
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": name, "path": "internal/store/store.go"}, "values": map[string]string{"role": test.role}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-06 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB06FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-06")
	for _, test := range []struct {
		name, function, role, want string
	}{
		{"repository owns database access", `export async function Read(pool: Pool): Promise<void> { await pool.query('SELECT 1'); }`, "repository", evaluator.StatusPass},
		{"service accesses database directly", `export async function Update(pool: Pool): Promise<void> { await pool.query('UPDATE users SET active = TRUE'); }`, "service", evaluator.StatusFail},
		{"database owner is unclassified", `export async function Read(pool: Pool): Promise<void> { await pool.query('SELECT 1'); }`, "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Pool { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", "import { Pool } from 'pg'; "+test.function)
			var declarations []map[string]any
			if test.role != "" {
				name := "Read"
				if test.role == "service" {
					name = "Update"
				}
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": name, "path": "src/store.ts"}, "values": map[string]string{"role": test.role}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-06 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB07FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-07")
	for _, test := range []struct {
		name, function, access, want string
	}{
		{"read-only read passes", `func Read(db *sql.DB) { _ = db.QueryRow("SELECT 1") }`, "read_only", evaluator.StatusPass},
		{"read-only write fails", `func Update(db *sql.DB) { _, _ = db.Exec("UPDATE users SET active = TRUE") }`, "read_only", evaluator.StatusFail},
		{"missing access mode is unknown", `func Read(db *sql.DB) { _ = db.QueryRow("SELECT 1") }`, "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport \"database/sql\"\n"+test.function+"\n")
			var declarations []map[string]any
			if test.access != "" {
				name := "Read"
				if test.access == "read_only" && strings.Contains(test.name, "write") {
					name = "Update"
				}
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": name, "path": "internal/store/store.go"}, "values": map[string]string{"database_access": test.access}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-07 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB07FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-07")
	for _, test := range []struct {
		name, function, access, want string
	}{
		{"read-only read passes", `export async function Read(pool: Pool): Promise<void> { await pool.query('SELECT 1'); }`, "read_only", evaluator.StatusPass},
		{"read-only write fails", `export async function Update(pool: Pool): Promise<void> { await pool.query('UPDATE users SET active = TRUE'); }`, "read_only", evaluator.StatusFail},
		{"missing access mode is unknown", `export async function Read(pool: Pool): Promise<void> { await pool.query('SELECT 1'); }`, "", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Pool { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", "import { Pool } from 'pg'; "+test.function)
			var declarations []map[string]any
			if test.access != "" {
				name := "Read"
				if strings.Contains(test.name, "write") {
					name = "Update"
				}
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": name, "path": "src/store.ts"}, "values": map[string]string{"database_access": test.access}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-07 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB08FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-08")
	for _, test := range []struct {
		name, function, owner, component, table, want string
	}{
		{"same component owns table", `func Read(db *sql.DB) { _ = db.QueryRow("SELECT * FROM users") }`, "orders", "orders", "users", evaluator.StatusPass},
		{"foreign component owns table", `func Read(db *sql.DB) { _ = db.QueryRow("SELECT * FROM users") }`, "identity", "orders", "users", evaluator.StatusFail},
		{"table ownership is missing", `func Read(db *sql.DB) { _ = db.QueryRow("SELECT * FROM users") }`, "", "orders", "users", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport \"database/sql\"\n"+test.function+"\n")
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Read", "path": "internal/store/store.go"}, "values": map[string]string{"component": test.component}}}
			if test.owner != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "file", "name": "internal/store/store.go"}, "values": map[string]string{"table_owner_users": test.owner}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-08 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB08FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-08")
	for _, test := range []struct {
		name, owner, component, table, want string
	}{
		{"same component owns table", "orders", "orders", "users", evaluator.StatusPass},
		{"foreign component owns table", "identity", "orders", "users", evaluator.StatusFail},
		{"table ownership is missing", "", "orders", "users", evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Pool { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", `import { Pool } from 'pg'; export async function Read(pool: Pool): Promise<void> { await pool.query('SELECT * FROM users'); }`)
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Read", "path": "src/store.ts"}, "values": map[string]string{"component": test.component}}}
			if test.owner != "" {
				declarations = append(declarations, map[string]any{"selector": map[string]string{"kind": "file", "name": "src/store.ts"}, "values": map[string]string{"table_owner_users": test.owner}})
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-08 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB09FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-09")
	for _, test := range []struct {
		name, source, want string
	}{
		{"literal query uses bind parameter", `func Search(db *sql.DB, name string) { _, _ = db.Query("SELECT * FROM users WHERE name = ?", name) }`, evaluator.StatusPass},
		{"untrusted value concatenated into query", `func Search(db *sql.DB, name string) { _, _ = db.Query("SELECT * FROM users WHERE name = '" + name + "'") }`, evaluator.StatusFail},
		{"dynamic query without source classification", `func Search(db *sql.DB, query string) { _, _ = db.Query(query) }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.23\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport \"database/sql\"\n"+test.source+"\n")
			var declarations []map[string]any
			if test.want == evaluator.StatusFail {
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Search", "path": "internal/store/store.go"}, "values": map[string]string{"untrusted_input": "true"}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-09 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB09FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-09")
	for _, test := range []struct {
		name, source, want string
	}{
		{"literal query uses bind parameter", `export async function Search(pool: Pool, name: string): Promise<void> { await pool.query('SELECT * FROM users WHERE name = $1', [name]); }`, evaluator.StatusPass},
		{"untrusted value interpolated into query", "export async function Search(pool: Pool, name: string): Promise<void> { await pool.query(`SELECT * FROM users WHERE name = '${name}'`); }", evaluator.StatusFail},
		{"dynamic query without source classification", `export async function Search(pool: Pool, query: string): Promise<void> { await pool.query(query); }`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Pool { query(sql: string, values?: readonly unknown[]): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/store.ts", "import { Pool } from 'pg'; "+test.source)
			var declarations []map[string]any
			if test.want == evaluator.StatusFail {
				declarations = []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Search", "path": "src/store.ts"}, "values": map[string]string{"untrusted_input": "true"}}}
			}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-09 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB10FromGoSource(t *testing.T) {
	policy := loadDatabasePolicy(t, "DB-10")
	for _, test := range []struct {
		name, body, want string
	}{
		{"write under exclusive mutex", `mu.Lock(); _, _ = db.Exec("UPDATE users SET active = TRUE"); mu.Unlock()`, evaluator.StatusPass},
		{"write without mutex", `_, _ = db.Exec("UPDATE users SET active = TRUE")`, evaluator.StatusFail},
		{"write under shared read lock", `mu.RLock(); _, _ = db.Exec("UPDATE users SET active = TRUE"); mu.RUnlock()`, evaluator.StatusFail},
		{"unsupported try-lock result is unknown", `if !mu.TryLock() { return }; _, _ = db.Exec("UPDATE users SET active = TRUE"); mu.Unlock()`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "go.mod", "module example.test/app\n\ngo 1.27.4\n")
			writeReferenceSource(t, root, "internal/store/store.go", "package store\nimport (\"database/sql\"; \"sync\")\nfunc Update(db *sql.DB, mu *sync.RWMutex, query string) {\n"+test.body+"\n}\n")
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Update", "path": "internal/store/store.go"}, "values": map[string]string{"requires_exclusive_lock": "true"}}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-10 from Go source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func TestDB10FromTypeScriptSource(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command("node", "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed")
	}
	policy := loadDatabasePolicy(t, "DB-10")
	for _, test := range []struct {
		name, body, want string
	}{
		{"write in async mutex callback", `return mutex.runExclusive(async () => { await pool.query('UPDATE users SET active = TRUE'); });`, evaluator.StatusPass},
		{"write without mutex callback", `await pool.query('UPDATE users SET active = TRUE');`, evaluator.StatusFail},
		{"dynamic SQL effect is unknown in callback", `return mutex.runExclusive(async () => { await pool.query(query); });`, evaluator.StatusUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeReferenceSource(t, root, "tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
			writeReferenceSource(t, root, "src/pg.d.ts", `declare module 'pg' { export class Pool { query(sql: string): Promise<unknown> } }`)
			writeReferenceSource(t, root, "src/async-mutex.d.ts", `declare module 'async-mutex' { export class Mutex { runExclusive<T>(callback: () => Promise<T>): Promise<T> } }`)
			writeReferenceSource(t, root, "src/store.ts", "import { Pool } from 'pg'; import { Mutex } from 'async-mutex'; export async function Update(pool: Pool, mutex: Mutex, query: string): Promise<void> { "+test.body+" }")
			declarations := []map[string]any{{"selector": map[string]string{"kind": "function", "name": "Update", "path": "src/store.ts"}, "values": map[string]string{"requires_exclusive_lock": "true"}}}
			result := evaluateArchitectureSource(t, policy, root, declarations)
			if result.Status != test.want {
				t.Fatalf("DB-10 from TypeScript source = %s, want %s; result: %#v", result.Status, test.want, result)
			}
		})
	}
}

func loadDatabasePolicy(t *testing.T, id string) manifest.Policy {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	policyDir := filepath.Join(filepath.Dir(source), "..", "..", "policies", "reference", "database")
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
