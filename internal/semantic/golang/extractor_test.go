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
	}
	got := Extract(calls)
	want := map[string]bool{"database.read": true, "database.write": true, "network.request": true, "log.write": true, "process.exec": true}
	if len(got) != len(want) {
		t.Fatalf("Extract() returned %#v, want %d operations", got, len(want))
	}
	for index, operation := range got {
		if !want[operation.Kind] {
			t.Fatalf("operation[%d].Kind = %q, not in expected operation set", index, operation.Kind)
		}
		delete(want, operation.Kind)
		if operation.Target == "" || operation.File == "" || operation.Line <= 0 {
			t.Fatalf("operation[%d] lost target or source evidence: %#v", index, operation)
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
