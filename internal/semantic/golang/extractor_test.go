package golang

import (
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
		{Caller: "release", Target: "database/sql.Close", Resolution: "external", File: "db.go", Line: 24, Column: 4},
		{Caller: "timeout", Target: "context.WithTimeout", Resolution: "external", File: "http.go", Line: 30, Column: 18, DurationNanos: "3000000000", DurationResolution: "exact"},
	}
	got := Extract(calls)
	want := map[string]int{"database.read": 2, "database.write": 2, "network.request": 1, "log.write": 1, "process.exec": 1, "cache.read": 1, "cache.write": 1, "resource.release": 1, "reliability.timeout": 1}
	if len(got) != 11 {
		t.Fatalf("Extract() returned %#v, want 11 operations", got)
	}
	for index, operation := range got {
		if want[operation.Kind] == 0 {
			t.Fatalf("operation[%d].Kind = %q, not in expected operation set", index, operation.Kind)
		}
		want[operation.Kind]--
		if operation.Target == "" || operation.File == "" || operation.Line <= 0 {
			t.Fatalf("operation[%d] lost target or source evidence: %#v", index, operation)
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
