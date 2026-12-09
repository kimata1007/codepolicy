package golang

import (
	"strings"
	"testing"

	goanalyzer "github.com/kimata1007/codepolicy/internal/analyzer/golang"
)

func TestExtractRecognizesResolvedStandardLibraryOperations(t *testing.T) {
	calls := []goanalyzer.Call{
		{Caller: "read", Target: "database/sql.QueryContext", Resolution: "external", File: "db.go", Line: 12, Column: 15},
		{Caller: "write", Target: "database/sql.ExecContext", Resolution: "external", File: "db.go", Line: 18, Column: 15},
		{Caller: "request", Target: "net/http.Do", Resolution: "external", File: "http.go", Line: 8, Column: 20},
		{Caller: "log", Target: "log/slog.Info", Resolution: "external", File: "log.go", Line: 5, Column: 6},
		{Caller: "exec", Target: "os/exec.CommandContext", Resolution: "external", File: "exec.go", Line: 4, Column: 10},
		{Caller: "sqlx-read", Target: "github.com/jmoiron/sqlx.GetContext", Resolution: "external", File: "sqlx.go", Line: 3, Column: 8},
		{Caller: "gorm-write", Target: "gorm.io/gorm.Create", Resolution: "external", File: "gorm.go", Line: 6, Column: 9},
		{Caller: "cache-read", Target: "github.com/redis/go-redis/v9.HGetAll", Resolution: "external", File: "cache.go", Line: 4, Column: 9},
		{Caller: "cache-write", Target: "github.com/redis/go-redis/v9.Set", Resolution: "external", File: "cache.go", Line: 8, Column: 9},
		{Caller: "cache-write-local-fixture", Target: "github.com/redis/go-redis/v9.Set", Resolution: "exact", File: "cache_fixture.go", Line: 9, Column: 9},
		{Caller: "cache-write-method", Target: "github.com/redis/go-redis/v9.(*Client).Set", Resolution: "external", File: "cache_method.go", Line: 10, Column: 9},
		{Caller: "release", Target: "database/sql.Close", Kind: "defer", Resolution: "external", File: "db.go", Line: 24, Column: 4},
		{Caller: "timeout", Target: "context.WithTimeout", Resolution: "external", File: "http.go", Line: 30, Column: 18, DurationNanos: 3000000000, DurationResolution: "exact"},
		{Caller: "timeout-cancel", Target: "context.CancelFunc", Resolution: "external", File: "http.go", Line: 31, Column: 9},
	}
	got := Extract(calls)
	want := map[string]int{"database.read": 2, "database.write": 2, "network.request": 1, "log.write": 1, "process.exec": 1, "cache.read": 1, "cache.write": 3, "resource.release": 1, "resource.acquire": 2, "reliability.timeout": 1, "reliability.timeout.cancel": 1}
	if len(got) != 16 {
		t.Fatalf("Extract() returned %#v, want 16 operations", got)
	}
	for index, operation := range got {
		if want[operation.Kind] == 0 {
			t.Fatalf("operation[%d].Kind = %q, not in expected operation set", index, operation.Kind)
		}
		want[operation.Kind]--
		if operation.Target == "" || operation.File == "" || operation.Line <= 0 {
			t.Fatalf("operation[%d] lost target or source evidence: %#v", index, operation)
		}
		if operation.Kind == "resource.release" && operation.CallKind != "defer" {
			t.Fatalf("release operation call kind = %q, want defer", operation.CallKind)
		}
	}
	for kind, count := range want {
		if count == 0 {
			delete(want, kind)
		}
	}
	if len(want) != 0 {
		t.Fatalf("Extract() missed operation kinds: %#v", want)
	}
}

func TestExtractPreservesDatabaseTimeoutMetadata(t *testing.T) {
	got := Extract([]goanalyzer.Call{{
		Caller: "load", Target: "database/sql.QueryContext", Resolution: "external",
		File: "db.go", Line: 12, Column: 20, DatabaseTimeoutNanos: 2500000000,
		DatabaseTimeoutResolution: "exact",
	}})
	for _, operation := range got {
		if operation.Kind == "database.read" && operation.DatabaseTimeoutNanos == 2500000000 && operation.DatabaseTimeoutResolution == "exact" {
			return
		}
	}
	t.Fatalf("Extract() database timeout = %#v", got)
}

func TestDatabaseTableExtractsOnlySupportedLiteralStatements(t *testing.T) {
	for _, test := range []struct {
		query, wantTable, wantResolution string
	}{
		{"SELECT * FROM users WHERE id = ?", "users", "exact"},
		{"UPDATE users SET active = ?", "users", "exact"},
		{"INSERT INTO app.accounts (id) VALUES (?)", "accounts", "exact"},
		{"DELETE FROM `audit.events` WHERE id = ?", "events", "exact"},
		{"WITH selected AS (SELECT * FROM users) SELECT * FROM selected", "", "unsupported"},
		{"SELECT * FROM (SELECT table_name FROM config)", "", "unsupported"},
		{"", "", "unknown"},
	} {
		gotTable, gotResolution := databaseTable(test.query)
		if gotTable != test.wantTable || gotResolution != test.wantResolution {
			t.Errorf("databaseTable(%q) = (%q, %q), want (%q, %q)", test.query, gotTable, gotResolution, test.wantTable, test.wantResolution)
		}
	}
}

func TestExtractUsesSemanticTargetWhenCallGraphTargetIsAnInternalID(t *testing.T) {
	calls := []goanalyzer.Call{{
		Caller: "store", Target: "client.go:5:method:Set",
		SemanticTarget: "github.com/redis/go-redis/v9.Set", Resolution: "exact",
		File: "cache.go", Line: 8, Column: 9,
	}}
	got := Extract(calls)
	if len(got) != 1 || got[0].Kind != "cache.write" || got[0].Target != calls[0].Target {
		t.Fatalf("Extract() = %#v, want cache.write retaining the model target", got)
	}
}

func TestExtractLeavesUnknownAndUnresolvedCallsUnclassified(t *testing.T) {
	calls := []goanalyzer.Call{
		{Target: "fmt.Sprint", Resolution: "external"},
		{Target: "database/sql.ExecContext", Resolution: "possible"},
		{Target: "database/sql.ExecContext", Resolution: "unknown"},
	}
	if got := Extract(calls); len(got) != 0 {
		t.Fatalf("Extract() = %#v, want no unsupported or unresolved operations", got)
	}
}

func TestExtractRecognizesDatabaseTransactionBoundaries(t *testing.T) {
	calls := []goanalyzer.Call{
		{Target: "database/sql.Begin", Resolution: "external", File: "db.go", Line: 3},
		{Target: "database/sql.BeginTx", Resolution: "external", File: "db.go", Line: 4},
		{Target: "database/sql.Commit", Resolution: "external", File: "db.go", Line: 8},
		{Target: "database/sql.Rollback", Resolution: "external", File: "db.go", Line: 10},
		{Target: "github.com/jmoiron/sqlx.BeginTxx", Resolution: "external", File: "sqlx.go", Line: 6},
		{Target: "gorm.io/gorm.Commit", Resolution: "external", File: "gorm.go", Line: 11},
		{Target: "database/sql.Commit", Resolution: "possible", File: "unknown.go", Line: 12},
	}
	got := Extract(calls)
	want := map[string]int{"transaction.begin": 3, "transaction.commit": 2, "transaction.rollback": 1}
	transactionCount := 0
	for _, operation := range got {
		if !strings.HasPrefix(operation.Kind, "transaction.") {
			continue
		}
		transactionCount++
		if want[operation.Kind] == 0 {
			t.Fatalf("unexpected transaction operation %#v", operation)
		}
		want[operation.Kind]--
	}
	for kind, count := range want {
		if count != 0 {
			t.Errorf("%s count = %d, want 0", kind, count)
		}
	}
	if transactionCount != 6 {
		t.Fatalf("Extract() returned %d transaction operations, want 6: %#v", transactionCount, got)
	}
}

func TestExtractAddsResourceAcquisitionFactsForHandleProducingCalls(t *testing.T) {
	calls := []goanalyzer.Call{
		{Target: "os.Open", Resolution: "external", File: "file.go", Line: 3, Column: 16},
		{Target: "database/sql.Open", Resolution: "external", File: "db.go", Line: 4, Column: 17},
		{Target: "database/sql.QueryContext", Resolution: "external", File: "db.go", Line: 8, Column: 14},
		{Target: "net.DialTimeout", Resolution: "external", File: "net.go", Line: 6, Column: 10},
		{Target: "net/http.Do", Resolution: "external", File: "http.go", Line: 9, Column: 18},
	}
	got := Extract(calls)
	want := map[string]int{
		"file.read": 1, "resource.acquire": 5, "database.read": 1,
		"network.connect": 1, "network.request": 1,
	}
	for _, operation := range got {
		if want[operation.Kind] == 0 {
			t.Fatalf("unexpected operation %#v", operation)
		}
		want[operation.Kind]--
	}
	for kind, count := range want {
		if count != 0 {
			t.Errorf("%s count = %d, want 0", kind, count)
		}
	}
}
