package typescript

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	analyzer "github.com/kimata1007/codepolicy/internal/analyzer/typescript"
	loader "github.com/kimata1007/codepolicy/internal/loader/typescript"
	"github.com/kimata1007/codepolicy/pkg/model"
)

func TestBuildEndToEndTypeScriptSystemModel(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command(node, "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
	write("src/model.ts", "export interface User { id: string }\nexport function user(id: string): User { return { id } }\n")
	write("src/pg.d.ts", "declare module 'pg' { export class Client { query(sql: string, ...values: unknown[]): Promise<unknown> } }\n")
	write("src/express.d.ts", "declare module 'express' { export interface Router { get(path: string, handler: (request: unknown, response: unknown) => void): void; post(path: string, handler: (request: unknown, response: unknown) => void): void } }\n")
	write("src/fs.d.ts", "declare module 'node:fs/promises' { export function readFile(path: string): Promise<string> }\n")
	write("src/db.ts", "import { Client } from 'pg'\nexport async function timeoutLoad(client: Client): Promise<unknown> { return client.query('SELECT 1', { query_timeout: 2500 }) }\nexport async function negativeTimeoutLoad(client: Client): Promise<unknown> { return client.query('SELECT 1', { query_timeout: -1 }) }\nexport async function dynamicTimeoutLoad(client: Client, timeout: number): Promise<unknown> { return client.query('SELECT 1', { query_timeout: timeout }) }\n")
	write("src/handler.ts", "import { user } from './model.js'\nimport { Client } from 'pg'\nimport { readFile } from 'node:fs/promises'\nimport type { Router } from 'express'\nexport function current(id: string): User { if (id.length > 0) return user(id); return { id: '' } }\nexport function dispatch(fn: (value: string) => string, value: string): string { return fn(value) }\nexport async function request(): Promise<Response> { console.info('request'); return fetch('https://api.example.test/health', { method: 'GET', signal: AbortSignal.timeout(5000) }) }\nexport async function defaultRequest(): Promise<Response> { return fetch('https://defaults.example.test/health') }\nexport async function dynamicTimeout(milliseconds: number): Promise<Response> { const signal = AbortSignal.timeout(milliseconds); return fetch('https://dynamic.example.test/health', { signal }) }\nexport async function load(client: Client): Promise<unknown> { return client.query('SELECT 1') }\nexport async function persist(client: Client, value: string): Promise<unknown> { return client.query('UPDATE users SET name = $1', value) }\nexport async function loadFile(): Promise<string> { return readFile('./data.json') }\nexport function route(router: Router, handler: (request: unknown, response: unknown) => void): void { router.get('/health', handler); router.post('/users', (_request, _response) => {}) }\n")
	repository, err := loader.Load(loader.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := analyzer.Analyze(context.Background(), analyzer.Options{Root: root, Configs: repository.Configs, Node: node})
	if err != nil {
		t.Fatal(err)
	}
	system, err := Build(model.Metadata{Repository: model.Repository{Root: "."}}, repository, analysis)
	if err != nil {
		t.Fatal(err)
	}
	if err := system.Validate(); err != nil {
		t.Fatalf("System Model is invalid: %v", err)
	}
	if len(system.Metadata.Languages) != 1 || system.Metadata.Languages[0] != "typescript" {
		t.Fatalf("languages = %v", system.Metadata.Languages)
	}
	var hasTypedDeclaration, hasDependency, hasCall, hasBranch, hasInterproceduralFlow, hasSemanticInput, hasUnknownCallFact, hasNetworkOperation, hasLogOperation, hasDatabaseRead, hasSafeDestination, hasDefaultFetchMethod, hasRoute, hasFileRead, hasExactRequestTimeout, hasUnknownRequestTimeout, hasAbsentRequestTimeout, hasExactDatabaseTimeout, hasUnknownDatabaseTimeout, hasNegativeDatabaseTimeout bool
	for _, item := range system.Nodes {
		if item.Name == "user" && item.Attributes["typescript"]["type"] != "" {
			hasTypedDeclaration = true
		}
		if item.Kind == "operation" && item.Attributes["codepolicy"]["operation"] == "network.request" {
			hasNetworkOperation = len(item.EvidenceIDs) > 0 && item.Location != nil
			hasSafeDestination = hasSafeDestination || (item.Attributes["codepolicy"]["destination"] == "api.example.test" && item.Attributes["codepolicy"]["request_method"] == "GET")
			if item.Attributes["codepolicy"]["destination"] == "defaults.example.test" {
				hasDefaultFetchMethod = item.Attributes["codepolicy"]["request_method"] == "GET" && item.Attributes["codepolicy"]["request_resolution"] == "exact"
				hasAbsentRequestTimeout = item.Attributes["codepolicy"]["request_timeout_resolution"] == "absent"
			}
			if item.Attributes["codepolicy"]["destination"] == "api.example.test" {
				hasExactRequestTimeout = item.Attributes["codepolicy"]["request_timeout_resolution"] == "exact" && item.Attributes["codepolicy"]["request_timeout_ns"] == int64(5000000000)
			}
			if item.Attributes["codepolicy"]["destination"] == "dynamic.example.test" {
				hasUnknownRequestTimeout = item.Attributes["codepolicy"]["request_timeout_resolution"] == "unknown"
			}
		}
		if item.Kind == "operation" && item.Attributes["codepolicy"]["operation"] == "log.write" {
			hasLogOperation = len(item.EvidenceIDs) > 0
		}
		if item.Kind == "operation" && item.Attributes["codepolicy"]["operation"] == "database.read" {
			hasDatabaseRead = len(item.EvidenceIDs) > 0
			if item.Attributes["codepolicy"]["database_timeout_ns"] == int64(2500000000) && item.Attributes["codepolicy"]["database_timeout_resolution"] == "exact" {
				hasExactDatabaseTimeout = true
			}
			if item.Attributes["codepolicy"]["database_timeout_resolution"] == "unknown" {
				hasUnknownDatabaseTimeout = true
			}
			if item.Attributes["codepolicy"]["database_timeout_ns"] == int64(-1000000) && item.Attributes["codepolicy"]["database_timeout_resolution"] == "exact" {
				hasNegativeDatabaseTimeout = true
			}
		}
		if item.Kind == "operation" && item.Attributes["codepolicy"]["operation"] == "api.route" {
			hasRoute = hasRoute || (item.Attributes["codepolicy"]["method"] == "POST" && item.Attributes["codepolicy"]["path"] == "/users")
		}
		if item.Kind == "operation" && item.Attributes["codepolicy"]["operation"] == "file.read" {
			hasFileRead = item.Attributes["codepolicy"]["path"] == "./data.json" && item.Attributes["codepolicy"]["path_resolution"] == "exact"
		}
	}
	for _, edge := range system.Edges {
		if edge.Kind == "depends_on" && edge.Certainty == "exact" {
			hasDependency = true
		}
		if edge.Kind == "calls" && edge.Attributes["typescript"]["resolution"] == "exact" {
			hasCall = true
		}
		if edge.Attributes["typescript"]["control_flow_kind"] == "branch" {
			hasBranch = true
		}
		if edge.Attributes["typescript"]["data_flow_kind"] == "call.argument" || edge.Attributes["typescript"]["data_flow_kind"] == "call.return" {
			hasInterproceduralFlow = true
		}
		if edge.Attributes["typescript"]["data_flow_kind"] == "semantic_input" || edge.Attributes["typescript"]["data_flow_kind"] == "direct_call_argument" {
			from, fromOK := system.Nodes[edge.From]
			to, toOK := system.Nodes[edge.To]
			if fromOK && toOK && from.Attributes["typescript"]["value_kind"] == "parameter" && to.Attributes["codepolicy"]["operation"] == "database.write" {
				hasSemanticInput = true
			}
		}
	}
	for _, fact := range system.Facts {
		if fact.Kind == "call.unresolved" && fact.Certainty == "unknown" {
			hasUnknownCallFact = true
		}
	}
	if !hasTypedDeclaration || !hasDependency || !hasCall || !hasBranch || !hasInterproceduralFlow || !hasSemanticInput || !hasUnknownCallFact || !hasNetworkOperation || !hasLogOperation || !hasDatabaseRead || !hasSafeDestination || !hasDefaultFetchMethod || !hasRoute || !hasFileRead || !hasExactRequestTimeout || !hasUnknownRequestTimeout || !hasAbsentRequestTimeout || !hasExactDatabaseTimeout || !hasUnknownDatabaseTimeout || !hasNegativeDatabaseTimeout {
		t.Fatalf("typed declaration=%t dependency=%t call=%t branch=%t interprocedural flow=%t semantic input=%t unknown call=%t network operation=%t log operation=%t database read=%t database timeout exact=%t unknown=%t negative=%t safe destination=%t default fetch method=%t route=%t file read=%t calls=%+v operations=%+v", hasTypedDeclaration, hasDependency, hasCall, hasBranch, hasInterproceduralFlow, hasSemanticInput, hasUnknownCallFact, hasNetworkOperation, hasLogOperation, hasDatabaseRead, hasExactDatabaseTimeout, hasUnknownDatabaseTimeout, hasNegativeDatabaseTimeout, hasSafeDestination, hasDefaultFetchMethod, hasRoute, hasFileRead, analysis.Calls, analysis.SemanticOperations)
	}
	coverage := map[string]string{}
	for _, item := range system.Coverage {
		coverage[item.Feature] = item.Status
	}
	if coverage["call_graph"] != "partial" || coverage["control_flow"] != "complete" || coverage["data_flow"] != "partial" {
		t.Fatalf("call/control/data-flow coverage = %s/%s/%s", coverage["call_graph"], coverage["control_flow"], coverage["data_flow"])
	}
	if coverage["api_contracts"] != "partial" {
		t.Fatalf("api_contracts coverage = %s", coverage["api_contracts"])
	}
	first, err := model.CanonicalJSON(system)
	if err != nil {
		t.Fatal(err)
	}
	second, err := model.CanonicalJSON(system)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("System Model encoding is not deterministic")
	}
}

func TestBuildTracksTransactionHandleIdentity(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	if err := exec.Command(node, "-e", "require.resolve('typescript')").Run(); err != nil {
		t.Skip("TypeScript compiler API is not installed locally")
	}
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("tsconfig.json", `{"compilerOptions":{"target":"ES2022","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"skipLibCheck":true},"include":["src/**/*.ts"]}`)
	write("src/pg.d.ts", `declare module 'pg' { export class Client { query(sql: string, ...values: unknown[]): Promise<unknown> } }`)
	write("src/store.ts", `import { Client } from 'pg'; export async function update(client: Client, name: string): Promise<void> { await client.query('BEGIN'); await client.query('UPDATE users SET name = $1', name); await client.query('COMMIT'); } export async function updateWithoutTransaction(client: Client, name: string): Promise<void> { await client.query('UPDATE users SET name = $1', name); }`)
	repository, err := loader.Load(loader.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := analyzer.Analyze(context.Background(), analyzer.Options{Root: root, Configs: repository.Configs, Node: node})
	if err != nil {
		t.Fatal(err)
	}
	system, err := Build(model.Metadata{Repository: model.Repository{Root: "."}}, repository, analysis)
	if err != nil {
		t.Fatal(err)
	}
	var begin, writeFact, unprotectedWrite *model.Fact
	for index := range system.Facts {
		fact := &system.Facts[index]
		if fact.Kind == "transaction.begin" {
			begin = fact
		}
		if fact.Kind == "database.write" && fact.Attributes["codepolicy"]["transaction_handle_resolution"] == "exact" {
			writeFact = fact
		}
		if fact.Kind == "database.write" && fact.Attributes["codepolicy"]["transaction_handle_resolution"] == "unresolved" {
			unprotectedWrite = fact
		}
	}
	if begin == nil || writeFact == nil || unprotectedWrite == nil {
		t.Fatalf("transaction facts missing: begin=%#v write=%#v unprotected=%#v", begin, writeFact, unprotectedWrite)
	}
	if writeFact.Attributes["codepolicy"]["database_handle_id"] == "" || writeFact.Attributes["codepolicy"]["database_handle_id"] != begin.Attributes["codepolicy"]["database_handle_id"] || writeFact.Attributes["codepolicy"]["transaction_handle_resolution"] != "exact" {
		t.Fatalf("transaction handle attributes = %#v", writeFact.Attributes["codepolicy"])
	}
	foundTransactionBegin := false
	for _, related := range writeFact.Related {
		foundTransactionBegin = foundTransactionBegin || related == begin.Subject
	}
	if !foundTransactionBegin {
		t.Fatalf("transaction write does not reference begin fact %s: %v", begin.Subject, writeFact.Related)
	}
	if unprotectedWrite.Attributes["codepolicy"]["transaction_handle_resolution"] != "unresolved" {
		t.Fatalf("unprotected write transaction resolution = %#v, want unresolved", unprotectedWrite.Attributes["codepolicy"])
	}
}
