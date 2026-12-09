package golang

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	goanalyzer "github.com/kimata1007/codepolicy/internal/analyzer/golang"
	goloader "github.com/kimata1007/codepolicy/internal/loader/golang"
	"github.com/kimata1007/codepolicy/pkg/model"
)

func TestBuildCombinesGoSourceAndExplicitCoverage(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport (\"fmt\"; \"context\"; \"database/sql\")\nfunc Run(active bool) { if active { fmt.Println(\"event\") }; if err := helper(); err != nil { return } }\nfunc helper() error { return nil }\nfunc persist(db *sql.DB, value string) error { _, err := db.ExecContext(context.Background(), \"UPDATE users SET name = ?\", value); return err }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	callGraph := goanalyzer.BuildCallGraph(analysis)
	got, err := Build(model.Metadata{}, loaded, analysis, callGraph)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if len(got.Nodes) < 3 || len(got.Evidence) == 0 {
		t.Fatalf("model nodes/evidence = %d/%d, want source graph and evidence", len(got.Nodes), len(got.Evidence))
	}
	if !hasEdge(got.Edges, "depends_on") || !hasEdge(got.Edges, "calls") || !hasEdge(got.Edges, "flows_to") {
		t.Fatalf("model edges = %#v, want dependency, call, and control-flow edges", got.Edges)
	}
	if !hasNodeKind(got.Nodes, "language_specific.go_basic_block") {
		t.Fatalf("model nodes = %#v, want language-specific Go basic blocks", got.Nodes)
	}
	if !hasNodeKind(got.Nodes, "language_specific.go_value") {
		t.Fatalf("model nodes = %#v, want Go SSA values for data-flow analysis", got.Nodes)
	}
	if !hasCallContext(got.Nodes) {
		t.Fatalf("model nodes = %#v, want call-site-specific Go blocks", got.Nodes)
	}
	if !hasFlowKind(got.Edges, "call.target") || !hasFlowKind(got.Edges, "call.return") {
		t.Fatalf("model flow edges = %#v, want interprocedural call and return edges", got.Edges)
	}
	if !hasDataFlowKind(got.Edges, "value.use") || !hasDataFlowKind(got.Edges, "value.definition") {
		t.Fatalf("model flow edges = %#v, want SSA value-use and value-definition edges", got.Edges)
	}
	if !hasSemanticInputFromParameter(got) {
		t.Fatalf("model flow edges = %#v, want parameter-to-database-write semantic input", got.Edges)
	}
	if !hasFlowCondition(got.Edges, "error_non_nil") {
		t.Fatalf("model flow edges = %#v, want the non-nil error branch condition", got.Edges)
	}
	if !hasEdge(got.Edges, "control_flow_entry") || !hasEdge(got.Edges, "control_flow_exit") {
		t.Fatalf("model edges = %#v, want explicit function CFG entry and exit references", got.Edges)
	}
	if coverageStatusFor(got.Coverage, "call_graph") != "complete" {
		t.Fatalf("call graph coverage = %#v, want complete", got.Coverage)
	}
	if coverageStatusFor(got.Coverage, "data_flow") != "partial" {
		t.Fatalf("data-flow coverage = %#v, want explicit partial coverage", got.Coverage)
	}
	if coverageStatusFor(got.Coverage, "control_flow") != "complete" {
		t.Fatalf("control-flow coverage = %#v, want complete", got.Coverage)
	}
	encoded, err := model.CanonicalJSON(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "event") {
		t.Fatal("model output contains a source string literal")
	}
	repeated, err := Build(model.Metadata{}, loaded, analysis, callGraph)
	if err != nil {
		t.Fatal(err)
	}
	repeatedJSON, err := model.CanonicalJSON(repeated)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != string(repeatedJSON) {
		t.Fatal("repeated model builds produced different canonical JSON")
	}
	if _, err := Build(model.Metadata{SchemaVersion: "0.2"}, loaded, analysis, callGraph); err == nil {
		t.Fatal("Build() accepted an unsupported schema version")
	}
}

func hasSemanticInputFromParameter(system model.Model) bool {
	for _, edge := range system.Edges {
		if edge.Kind != "flows_to" || edge.Attributes["go"]["data_flow_kind"] != "direct_call_argument" {
			continue
		}
		from, fromOK := system.Nodes[edge.From]
		to, toOK := system.Nodes[edge.To]
		if fromOK && toOK && from.Attributes["go"]["value_kind"] == "parameter" && to.Attributes["codepolicy"]["operation"] == "database.write" {
			return true
		}
	}
	return false
}

func TestBuildPreservesLIFODeferFlowEdges(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nfunc Run() { defer first(); defer second() }\nfunc first() {}\nfunc second() {}\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasFlowKind(got.Edges, "defer.target") || !hasFlowKind(got.Edges, "defer.return") {
		t.Fatalf("model flow edges = %#v, want deferred target and return edges", got.Edges)
	}
}

func TestBuildReportsUnmodeledChannelScheduling(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nfunc Run(input <-chan int, output chan<- int) { select { case value := <-input: output <- value; default: } }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if coverageStatusFor(got.Coverage, "control_flow") != "partial" {
		t.Fatalf("control-flow coverage = %#v, want partial for channel operations", got.Coverage)
	}
	for _, diagnostic := range got.Diagnostics {
		if diagnostic.Code == "control_flow_channel_scheduling_unmodeled" {
			return
		}
	}
	t.Fatalf("model diagnostics = %#v, want channel scheduling diagnostic", got.Diagnostics)
}

func TestBuildReportsIncompleteInterfaceDispatch(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\ntype Worker interface { Work() }\nfunc Serve(worker Worker) { worker.Work() }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if coverageStatusFor(got.Coverage, "control_flow") != "partial" {
		t.Fatalf("control-flow coverage = %#v, want partial for unresolved interface dispatch", got.Coverage)
	}
	var controlFlowIncomplete, dataFlowIncomplete bool
	for _, diagnostic := range got.Diagnostics {
		controlFlowIncomplete = controlFlowIncomplete || diagnostic.Code == "control_flow_dispatch_targets_incomplete"
		dataFlowIncomplete = dataFlowIncomplete || diagnostic.Code == "data_flow_unresolved_dispatch"
	}
	if !controlFlowIncomplete || !dataFlowIncomplete {
		t.Fatalf("model diagnostics = %#v, want control-flow and data-flow incomplete dispatch diagnostics", got.Diagnostics)
	}
}

func TestBuildSerializesStaticCallDataFlowPropagation(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nfunc Caller(input int) int { return increment(input) }\nfunc increment(value int) int { return value + 1 }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "argument") || !hasDataFlowKind(got.Edges, "return") {
		t.Fatalf("model flow edges = %#v, want static argument and return propagation", got.Edges)
	}
}

func TestBuildSerializesFunctionLocalFieldDataFlow(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\ntype Record struct { Name string }\nfunc Copy() string { var record Record; record.Name = \"value\"; return record.Name }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "field.store") || !hasDataFlowKind(got.Edges, "field.load") {
		t.Fatalf("model flow edges = %#v, want local field store and load propagation", got.Edges)
	}
}

func TestBuildSerializesStackPointerAliasFieldDataFlow(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\ntype Record struct { Name string }\nfunc Copy() string { var record Record; var alias *Record; alias = &record; alias.Name = \"value\"; return record.Name }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "field.store") || !hasDataFlowKind(got.Edges, "field.load") {
		t.Fatalf("model flow edges = %#v, want aliased local field store and load propagation", got.Edges)
	}
}

func TestBuildSerializesInterproceduralFieldAliases(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\ntype Record struct { Name string }\nfunc SetName(record *Record, name string) { record.Name = name }\nfunc ReadName() string { var record Record; SetName(&record, \"value\"); return record.Name }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "field.alias") || !hasDataFlowKind(got.Edges, "field.store") || !hasDataFlowKind(got.Edges, "field.load") {
		t.Fatalf("model flow edges = %#v, want serialized pointer argument alias, field store, and field load edges", got.Edges)
	}
}

func TestBuildSerializesPointerReturnFieldAliases(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\ntype Record struct { Name string }\nfunc NewRecord() *Record { record := new(Record); record.Name = \"value\"; return record }\nfunc ReadName() string { return NewRecord().Name }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "field.alias") || !hasDataFlowKind(got.Edges, "field.store") || !hasDataFlowKind(got.Edges, "field.load") {
		t.Fatalf("model flow edges = %#v, want serialized pointer return alias, field store, and field load edges", got.Edges)
	}
}

func TestBuildSerializesClosureCaptureDataFlow(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nfunc ReadCaptured(input string) string { read := func() string { return input }; return read() }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "closure.capture") || !hasDataFlowKind(got.Edges, "memory.store") || !hasDataFlowKind(got.Edges, "memory.alias") || !hasDataFlowKind(got.Edges, "memory.load") {
		t.Fatalf("model flow edges = %#v, want serialized closure capture and captured-cell store/alias/load edges", got.Edges)
	}
}

func TestBuildSerializesInterproceduralMemoryAliases(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nfunc Write(target *string, input string) { *target = input }\nfunc Create(input string) *string { value := new(string); *value = input; return value }\nfunc Read(target *string) string { return *target }\nfunc Through(input string) string { value := Create(input); Write(value, input); return Read(value) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "memory.alias") || !hasDataFlowKind(got.Edges, "memory.store") || !hasDataFlowKind(got.Edges, "memory.load") {
		t.Fatalf("model flow edges = %#v, want serialized interprocedural memory aliases and store/load edges", got.Edges)
	}
}

func TestBuildSerializesMultipleCallResultPropagation(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nfunc Caller(input int) (int, error) { value, err := pair(input); return value, err }\nfunc pair(value int) (int, error) { return value + 1, nil }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "return") {
		t.Fatalf("model flow edges = %#v, want multi-result call return propagation", got.Edges)
	}
}

func TestBuildSerializesValueTransformationEdges(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nfunc Add(input int) int { return input + 1 }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	if !hasDataFlowKind(got.Edges, "value.transform") {
		t.Fatalf("model flow edges = %#v, want serialized SSA value transformation edges", got.Edges)
	}
}

func TestBuildExtractsResolvedGoLibraryOperations(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport (\"context\"; \"database/sql\"; \"log\")\nfunc Read(db *sql.DB, logger *log.Logger) { rows, _ := db.QueryContext(context.Background(), \"select 1\"); if rows != nil { _ = rows.Close() }; logger.Printf(\"done\") }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	facts := map[string]model.Fact{}
	for _, fact := range got.Facts {
		facts[fact.Kind] = fact
	}
	for _, kind := range []string{"database.read", "log.write"} {
		fact, ok := facts[kind]
		if !ok || fact.Provenance != "extracted" || fact.Certainty != "exact" || len(fact.EvidenceIDs) == 0 || len(fact.Related) != 1 {
			t.Fatalf("fact %s = %#v; want extracted operation with source evidence and resolved target", kind, fact)
		}
	}
	if coverageStatusFor(got.Coverage, "semantic_operations") != "partial" {
		t.Fatalf("semantic-operation coverage = %#v, want partial for the supported library subset", got.Coverage)
	}
}

func TestBuildPreservesNetworkDestinationUncertaintyWithoutURLSecrets(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"net/http\"\nfunc Known() { _, _ = http.Get(\"https://api.example.com/v1?token=private\") }\nfunc Dynamic(endpoint string) { _, _ = http.Get(endpoint) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var exact, unknown bool
	for _, fact := range got.Facts {
		if fact.Kind != "network.request" {
			continue
		}
		attributes := fact.Attributes["codepolicy"]
		if attributes["destination"] == "api.example.com" && attributes["destination_resolution"] == "exact" {
			exact = true
		}
		if _, hasDestination := attributes["destination"]; !hasDestination && attributes["destination_resolution"] == "unknown" {
			unknown = true
		}
	}
	if !exact || !unknown {
		t.Fatalf("network.request facts = %#v; want sanitized known host and explicit unknown dynamic destination", got.Facts)
	}
	encoded, err := model.CanonicalJSON(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private") {
		t.Fatal("System Model leaked URL query data while retaining destination evidence")
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "semantic_operations" && (coverage.Status != "partial" || coverage.UnresolvedCount == 0) {
			t.Fatalf("semantic-operation coverage = %#v, want partial coverage with unresolved destination count", coverage)
		}
	}
}

func TestBuildLinksHTTPRequestsToPropagatedContextTimeouts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", `package app
import (
	"context"
	"net/http"
	"time"
)
func Timed(ctx context.Context, client *http.Client) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.test", nil)
	if err != nil { return err }
	resp, err := client.Do(req)
	if err != nil { return err }
	return resp.Body.Close()
}

func Untimed(client *http.Client) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.test", nil)
	if err != nil { return err }
	resp, err := client.Do(req)
	if err != nil { return err }
	return resp.Body.Close()
}
func Dynamic(ctx context.Context, client *http.Client, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.test", nil)
	if err != nil { return err }
	resp, err := client.Do(req)
	if err != nil { return err }
	return resp.Body.Close()
}
`)
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]any{
		"Timed":   {"request_timeout_resolution": "exact", "request_timeout_ns": int64(3000000000)},
		"Untimed": {"request_timeout_resolution": "absent"},
		"Dynamic": {"request_timeout_resolution": "unknown"},
	}
	found := map[string]bool{}
	for _, fact := range got.Facts {
		if fact.Kind != "network.request" {
			continue
		}
		for _, edge := range got.Edges {
			if edge.Kind != "contains" || edge.To != fact.Subject {
				continue
			}
			node, ok := got.Nodes[edge.From]
			if !ok || node.Kind != "function" {
				continue
			}
			attributes := fact.Attributes["codepolicy"]
			wantAttributes, ok := want[node.Name]
			if !ok {
				continue
			}
			for key, value := range wantAttributes {
				if attributes[key] != value {
					t.Fatalf("%s request timeout attribute %s = %#v, want %#v; fact=%#v", node.Name, key, attributes[key], value, fact)
				}
			}
			found[node.Name] = true
		}
	}
	for name := range want {
		if !found[name] {
			t.Errorf("no network.request fact found for %s", name)
		}
	}
}

func TestBuildLinksDatabaseOperationsToPropagatedContextTimeouts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/dbtime\n\ngo 1.27.4\n")
	write(t, root, "main.go", `package app
import (
	"context"
	"database/sql"
	"time"
)
func Fixed(ctx context.Context, db *sql.DB) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _ = db.QueryContext(queryCtx, "SELECT 1")
}
func Missing(db *sql.DB) { _, _ = db.Query("SELECT 1") }
func Dynamic(ctx context.Context, db *sql.DB, timeout time.Duration) {
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, _ = db.ExecContext(queryCtx, "UPDATE users SET name = 'x'")
}
func Injected(ctx context.Context, db *sql.DB) { _, _ = db.QueryContext(ctx, "SELECT 1") }
`)
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]any{
		"Fixed":    {"database_timeout_resolution": "exact", "database_timeout_ns": int64(5000000000)},
		"Missing":  {"database_timeout_resolution": "absent"},
		"Dynamic":  {"database_timeout_resolution": "unknown"},
		"Injected": {"database_timeout_resolution": "unknown"},
	}
	found := map[string]bool{}
	for _, fact := range got.Facts {
		if fact.Kind != "database.read" && fact.Kind != "database.write" && fact.Kind != "database.query" {
			continue
		}
		for _, edge := range got.Edges {
			if edge.Kind != "contains" || edge.To != fact.Subject {
				continue
			}
			caller, ok := got.Nodes[edge.From]
			if !ok || caller.Kind != "function" {
				continue
			}
			attributes, ok := want[caller.Name]
			if !ok {
				continue
			}
			for key, expected := range attributes {
				if actual := fact.Attributes["codepolicy"][key]; actual != expected {
					t.Fatalf("%s %s = %#v, want %#v", caller.Name, key, actual, expected)
				}
			}
			found[caller.Name] = true
		}
	}
	for name := range want {
		if !found[name] {
			t.Errorf("no database operation fact found for %s", name)
		}
	}
}

func TestBuildExtractsResolvedNetHTTPRouteFacts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"net/http\"\nfunc listItems(http.ResponseWriter, *http.Request) {}\nfunc Auth(next func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) { return next }\nfunc Register() { http.HandleFunc(\"GET /items/{id}\", listItems); http.HandleFunc(\"/converted\", http.HandlerFunc(listItems)); http.HandleFunc(\"/wrapped\", Auth(listItems)); pattern := \"/dynamic\"; http.HandleFunc(pattern, listItems) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var exact, wrappedUnknown, unknown bool
	for _, fact := range got.Facts {
		if fact.Kind != "api.route" {
			continue
		}
		attributes := fact.Attributes["codepolicy"]
		if attributes["method"] == "GET" && attributes["path"] == "/items/{id}" && attributes["resolution"] == "exact" && attributes["handler_resolution"] == "exact" {
			exact = len(fact.EvidenceIDs) > 0 && len(fact.Related) == 1
		}
		if attributes["resolution"] == "unknown" {
			unknown = true
		}
		if attributes["path"] == "/wrapped" {
			_, hasHandler := attributes["handler"]
			wrappedUnknown = attributes["resolution"] == "exact" && attributes["handler_resolution"] == "unknown" && !hasHandler && len(fact.Related) == 0
		}
	}
	if !exact || !wrappedUnknown || !unknown {
		t.Fatalf("api.route facts = %#v; want direct and wrapped handler certainty preserved", got.Facts)
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "api_contracts" && coverage.Status != "partial" {
			t.Fatalf("api-contract coverage = %#v, want partial", coverage)
		}
	}
}

func TestBuildRecordsHTTPRouteContractCandidateWithoutHostMapping(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"net/http\"\nfunc listItems(http.ResponseWriter, *http.Request) {}\nfunc Register() { http.HandleFunc(\"GET /v1/items\", listItems); _, _ = http.Get(\"https://api.example.com/v1/items?token=private\") }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var request, route, communication *model.Fact
	for index := range got.Facts {
		fact := &got.Facts[index]
		switch fact.Kind {
		case "network.request":
			request = fact
		case "api.route":
			route = fact
		case "component.communication":
			communication = fact
		}
	}
	if request == nil || route == nil || communication == nil {
		t.Fatalf("HTTP facts = %#v; want request, route, and communication candidate", got.Facts)
	}
	requestAttributes := request.Attributes["codepolicy"]
	if requestAttributes["request_method"] != "GET" || requestAttributes["request_path"] != "/v1/items" || requestAttributes["destination"] != "api.example.com" {
		t.Fatalf("network request attributes = %#v; want sanitized method, path, and host", requestAttributes)
	}
	routeAttributes := route.Attributes["codepolicy"]
	if !contains(communication.Related, route.Subject) || communication.Certainty != "possible" ||
		communication.Attributes["codepolicy"]["reason"] != "destination_service_unmapped" ||
		routeAttributes["method"] != "GET" || routeAttributes["path"] != "/v1/items" {
		t.Fatalf("communication candidate = %#v, route = %#v; expected an honest possible match with unresolved host ownership", communication, route)
	}
	encoded, err := model.CanonicalJSON(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private") {
		t.Fatal("System Model leaked HTTP query data")
	}
	if coverageStatusFor(got.Coverage, "component_communication") != "partial" {
		t.Fatalf("component communication coverage = %#v; want partial", got.Coverage)
	}
}

func TestBuildPreservesConstantAndUnknownContextTimeouts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport (\"context\"; \"time\")\nfunc Fixed(ctx context.Context) { _, _ = context.WithTimeout(ctx, 3*time.Second) }\nfunc Dynamic(ctx context.Context, timeout time.Duration) { _, _ = context.WithTimeout(ctx, timeout) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var exact, unknown bool
	for _, fact := range got.Facts {
		if fact.Kind != "reliability.timeout" {
			continue
		}
		attributes := fact.Attributes["codepolicy"]
		if attributes["duration_ns"] == int64(3000000000) && attributes["duration_resolution"] == "exact" {
			exact = true
		}
		if _, hasDuration := attributes["duration_ns"]; !hasDuration && attributes["duration_resolution"] == "unknown" {
			unknown = true
		}
	}
	if !exact || !unknown {
		t.Fatalf("timeout facts = %#v; want exact constant and unknown dynamic durations", got.Facts)
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "reliability" && (coverage.Status != "partial" || coverage.UnresolvedCount == 0) {
			t.Fatalf("reliability coverage = %#v, want partial coverage with unknown duration count", coverage)
		}
	}
}

func TestBuildExtractsHTTPResponseStatusesWithoutBodyText(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"net/http\"\nfunc Respond(w http.ResponseWriter, r *http.Request, status int) { w.WriteHeader(http.StatusForbidden); http.Error(w, \"private message\", http.StatusUnauthorized); http.Redirect(w, r, \"/\", http.StatusFound); http.NotFound(w, r); w.WriteHeader(status) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	want := map[int64]bool{403: false, 401: false, 302: false, 404: false}
	var unknown bool
	for _, fact := range got.Facts {
		if fact.Kind != "api.response" {
			continue
		}
		attributes := fact.Attributes["codepolicy"]
		if status, ok := attributes["status"].(int64); ok && attributes["resolution"] == "exact" {
			want[status] = true
		}
		if _, hasStatus := attributes["status"]; !hasStatus && attributes["resolution"] == "unknown" {
			unknown = true
		}
	}
	for status, found := range want {
		if !found {
			t.Fatalf("api.response facts = %#v; missing exact status %d", got.Facts, status)
		}
	}
	if !unknown {
		t.Fatalf("api.response facts = %#v; want unknown dynamic status", got.Facts)
	}
	encoded, err := model.CanonicalJSON(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private message") {
		t.Fatal("System Model leaked response body text while retaining status evidence")
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "api_contracts" && (coverage.Status != "partial" || coverage.UnresolvedCount == 0) {
			t.Fatalf("api-contract coverage = %#v, want partial with unresolved response status", coverage)
		}
	}
}

func TestBuildExtractsSQLTransactionBoundariesWithPartialStateCoverage(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"database/sql\"\nfunc Use(db *sql.DB) { tx, _ := db.Begin(); if tx != nil { _ = tx.Commit(); _ = tx.Rollback() } }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	want := map[string]int{"transaction.begin": 1, "transaction.commit": 1, "transaction.rollback": 1}
	for _, fact := range got.Facts {
		if _, ok := want[fact.Kind]; !ok {
			continue
		}
		if fact.Provenance != "extracted" || fact.Certainty != "exact" || len(fact.EvidenceIDs) == 0 {
			t.Fatalf("transaction fact lost source evidence or certainty: %#v", fact)
		}
		want[fact.Kind]--
	}
	for kind, count := range want {
		if count != 0 {
			t.Errorf("%s count = %d, want 0", kind, count)
		}
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "transaction_state" && (coverage.Status != "partial" || coverage.UnresolvedCount != 3) {
			t.Fatalf("transaction-state coverage = %#v, want partial with three unpaired boundaries", coverage)
		}
	}
}

func TestBuildPreservesDeferredResourceReleaseAndPartialCoverage(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"database/sql\"\nfunc CloseRows(rows *sql.Rows) { defer rows.Close() }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	callGraph := goanalyzer.BuildCallGraph(analysis)
	var closeCalls []goanalyzer.Call
	for _, call := range callGraph.Calls {
		if strings.HasSuffix(call.Target, ".Close") {
			closeCalls = append(closeCalls, call)
		}
	}
	got, err := Build(model.Metadata{}, loaded, analysis, callGraph)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var release bool
	for _, fact := range got.Facts {
		if fact.Kind != "resource.release" {
			continue
		}
		node := got.Nodes[fact.Subject]
		release = node.Attributes["go"]["call_kind"] == "defer" && len(fact.EvidenceIDs) > 0
	}
	if !release {
		t.Fatalf("resource.release facts = %#v; want deferred release evidence", got.Facts)
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "resource_state" && (coverage.Status != "partial" || coverage.UnresolvedCount != 1) {
			t.Fatalf("resource-state coverage = %#v, want partial with one unpaired release; Close calls = %#v", coverage, closeCalls)
		}
	}
}

func TestBuildTracksResourceAcquisitionAndDeferredRelease(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"os\"\nfunc OpenFile(path string) { file, _ := os.Open(path); if file != nil { defer file.Close() } }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	calls := goanalyzer.BuildCallGraph(analysis)
	got, err := Build(model.Metadata{}, loaded, analysis, calls)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	want := map[string]int{"file.read": 1, "resource.acquire": 1, "resource.release": 1}
	var acquireSubject, releaseSubject string
	for _, fact := range got.Facts {
		if _, ok := want[fact.Kind]; !ok {
			continue
		}
		if fact.Provenance != "extracted" || len(fact.EvidenceIDs) == 0 {
			t.Fatalf("resource operation fact lost evidence: %#v", fact)
		}
		want[fact.Kind]--
		if fact.Kind == "resource.acquire" {
			acquireSubject = fact.Subject
		}
		if fact.Kind == "resource.release" {
			releaseSubject = fact.Subject
		}
	}
	for kind, count := range want {
		if count != 0 {
			t.Errorf("%s count = %d, want 0", kind, count)
		}
	}
	for _, fact := range got.Facts {
		if fact.Kind == "resource.release" && fact.Subject == releaseSubject && !contains(fact.Related, acquireSubject) {
			t.Fatalf("resource release does not reference its acquisition: %#v", fact)
		}
		if fact.Kind == "resource.acquire" && fact.Subject == acquireSubject && !contains(fact.Related, releaseSubject) {
			t.Fatalf("resource acquisition does not reference its release: %#v", fact)
		}
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "resource_state" && (coverage.Status != "partial" || coverage.UnresolvedCount != 2) {
			t.Fatalf("resource-state coverage = %#v, want partial with unpaired acquire/release", coverage)
		}
	}
}

func TestBuildProvesResourceReleaseOnAllExitPaths(t *testing.T) {
	tests := []struct {
		name           string
		source         string
		wantGuarantee  bool
		wantReleaseSet bool
		wantUnresolved int
	}{
		{
			name:          "unconditional defer",
			source:        `package app; import "os"; func Run(path string) { file, _ := os.Open(path); defer file.Close() }`,
			wantGuarantee: true,
		},
		{
			name:          "successful acquisition error check",
			source:        `package app; import "os"; func Run(path string) { file, err := os.Open(path); if err != nil { return }; defer file.Close() }`,
			wantGuarantee: true,
		},
		{
			name:           "success path returns without release",
			source:         `package app; import "os"; func Run(path string) { file, err := os.Open(path); if err != nil { return }; if path == "" { return }; defer file.Close() }`,
			wantUnresolved: 2,
		},
		{
			name:           "alternative releases cover both branches",
			source:         `package app; import "os"; func Run(path string) { file, _ := os.Open(path); if path == "" { _ = file.Close() } else { _ = file.Close() } }`,
			wantGuarantee:  true,
			wantReleaseSet: true,
		},
		{
			name:          "direct close before process exit",
			source:        `package app; import "os"; func Run(path string) { file, _ := os.Open(path); _ = file.Close(); os.Exit(1) }`,
			wantGuarantee: true,
		},
		{
			name:           "process exit skips deferred close",
			source:         `package app; import "os"; func Run(path string) { file, _ := os.Open(path); defer file.Close(); os.Exit(1) }`,
			wantUnresolved: 2,
		},
		{
			name:           "log fatal skips deferred close",
			source:         `package app; import ("log"; "os"); func Run(path string) { file, _ := os.Open(path); defer file.Close(); log.Fatal("failure") }`,
			wantUnresolved: 2,
		},
		{
			name:           "Goexit before direct close",
			source:         `package app; import ("os"; "runtime"); func Run(path string) { file, _ := os.Open(path); runtime.Goexit(); _ = file.Close() }`,
			wantUnresolved: 2,
		},
		{
			name:          "deferred close runs during Goexit",
			source:        `package app; import ("os"; "runtime"); func Run(path string) { file, _ := os.Open(path); defer file.Close(); runtime.Goexit() }`,
			wantGuarantee: true,
		},
		{
			name:           "early return bypasses close",
			source:         `package app; import "os"; func Run(path string) { file, _ := os.Open(path); if path == "" { return }; _ = file.Close() }`,
			wantUnresolved: 2,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
			write(t, root, "main.go", test.source+"\n")
			loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
			if err != nil {
				t.Fatal(err)
			}
			analysis, err := goanalyzer.Analyze(root, loaded.Packages)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
			if err != nil {
				t.Fatal(err)
			}
			if err := got.Validate(); err != nil {
				t.Fatalf("Build() returned an invalid model: %v", err)
			}
			for _, kind := range []string{"resource.acquire", "resource.release"} {
				found := false
				for _, fact := range got.Facts {
					if fact.Kind != kind {
						continue
					}
					found = true
					guarantee := fact.Attributes["codepolicy"]["release_guarantee"] == "all_exit_paths"
					wantFactGuarantee := test.wantGuarantee && (kind == "resource.acquire" || !test.wantReleaseSet)
					if guarantee != wantFactGuarantee {
						t.Fatalf("%s release guarantee = %v, want %v: %#v", kind, guarantee, wantFactGuarantee, fact)
					}
				}
				if !found {
					t.Fatalf("missing %s fact", kind)
				}
			}
			if test.wantReleaseSet {
				releaseSetCount := 0
				for _, fact := range got.Facts {
					if fact.Kind == "resource.release" && fact.Attributes["codepolicy"]["release_set_guarantee"] == "all_exit_paths" {
						releaseSetCount++
					}
				}
				if releaseSetCount != 2 {
					t.Fatalf("release set guarantees = %d, want two contributing release sites: %#v", releaseSetCount, got.Facts)
				}
			}
			for _, coverage := range got.Coverage {
				if coverage.Feature == "resource_state" && coverage.UnresolvedCount != test.wantUnresolved {
					t.Fatalf("resource-state coverage = %#v, want unresolved count %d", coverage, test.wantUnresolved)
				}
			}
		})
	}
}

func TestBuildLeavesAmbiguousResourceAliasesUnlinked(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"os\"\nfunc OpenFile(path string, alternate bool) { var file *os.File; if alternate { file, _ = os.Open(path) } else { file, _ = os.Open(path) }; if file != nil { _ = file.Close() } }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var acquisitions []string
	var release string
	for _, fact := range got.Facts {
		switch fact.Kind {
		case "resource.acquire":
			acquisitions = append(acquisitions, fact.Subject)
		case "resource.release":
			release = fact.Subject
		}
	}
	if len(acquisitions) != 2 || release == "" {
		t.Fatalf("resource facts = acquisitions %v, release %q; want two acquisitions and one release", acquisitions, release)
	}
	for _, fact := range got.Facts {
		if fact.Subject == release && fact.Kind == "resource.release" {
			for _, acquisition := range acquisitions {
				if contains(fact.Related, acquisition) {
					t.Fatalf("ambiguous release was linked to acquisition %s: %#v", acquisition, fact)
				}
			}
		}
	}
}

func TestBuildLinksTransactionOutcomesToUniqueBegin(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"database/sql\"\nfunc Run(db *sql.DB) error { tx, err := db.Begin(); if err != nil { return err }; defer tx.Rollback(); return tx.Commit() }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	subjects := make(map[string]string)
	for _, fact := range got.Facts {
		if strings.HasPrefix(fact.Kind, "transaction.") {
			subjects[fact.Kind] = fact.Subject
		}
	}
	for _, kind := range []string{"transaction.begin", "transaction.commit", "transaction.rollback"} {
		if subjects[kind] == "" {
			t.Fatalf("missing %s fact: %#v", kind, got.Facts)
		}
	}
	for _, fact := range got.Facts {
		if fact.Kind == "transaction.begin" && fact.Subject == subjects[fact.Kind] {
			if !contains(fact.Related, subjects["transaction.commit"]) || !contains(fact.Related, subjects["transaction.rollback"]) {
				t.Fatalf("transaction begin does not reference both outcomes: %#v", fact)
			}
		}
		if (fact.Kind == "transaction.commit" || fact.Kind == "transaction.rollback") && !contains(fact.Related, subjects["transaction.begin"]) {
			t.Fatalf("%s does not reference its begin: %#v", fact.Kind, fact)
		}
		if strings.HasPrefix(fact.Kind, "transaction.") && fact.Attributes["codepolicy"]["outcome_attempt_guarantee"] != "all_success_paths" {
			t.Fatalf("%s lacks the successful-path outcome guarantee: %#v", fact.Kind, fact)
		}
	}
	if coverageStatusFor(got.Coverage, "transaction_state") != "partial" {
		t.Fatalf("transaction-state coverage = %#v, want partial because cross-function and unsupported flows remain", got.Coverage)
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "transaction_state" && coverage.UnresolvedCount != 0 {
			t.Fatalf("transaction-state coverage = %#v, want zero unresolved operations for the proven local flow", coverage)
		}
	}
}

func TestBuildDoesNotGuaranteeTransactionOutcomeOnUnfinishedSuccessPath(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"database/sql\"\nfunc Run(db *sql.DB, stop bool) error { tx, err := db.Begin(); if err != nil { return err }; if stop { return nil }; return tx.Commit() }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	for _, fact := range got.Facts {
		if strings.HasPrefix(fact.Kind, "transaction.") && fact.Attributes["codepolicy"]["outcome_attempt_guarantee"] != nil {
			t.Fatalf("unfinished successful-begin path received an outcome guarantee: %#v", fact)
		}
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "transaction_state" && coverage.UnresolvedCount != 2 {
			t.Fatalf("transaction-state coverage = %#v, want two unresolved operations", coverage)
		}
	}
}

func TestBuildDoesNotGuaranteeDeferredRollbackBeforeProcessExit(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport (\"database/sql\"; \"os\")\nfunc Run(db *sql.DB) { tx, err := db.Begin(); if err != nil { return }; defer tx.Rollback(); os.Exit(1) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	for _, fact := range got.Facts {
		if strings.HasPrefix(fact.Kind, "transaction.") && fact.Attributes["codepolicy"]["outcome_attempt_guarantee"] != nil {
			t.Fatalf("deferred rollback bypassed by process exit received a guarantee: %#v", fact)
		}
	}
}

func TestBuildLinksTransactionOutcomesAcrossStaticCalls(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"database/sql\"\nfunc beginTx(db *sql.DB) (*sql.Tx, error) { return db.Begin() }\nfunc commitTx(tx *sql.Tx) error { return tx.Commit() }\nfunc rollbackTx(tx *sql.Tx) error { return tx.Rollback() }\nfunc Run(db *sql.DB) error { tx, err := beginTx(db); if err != nil { return err }; defer rollbackTx(tx); return commitTx(tx) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	subjects := make(map[string]string)
	for _, fact := range got.Facts {
		if strings.HasPrefix(fact.Kind, "transaction.") {
			subjects[fact.Kind] = fact.Subject
		}
	}
	for _, kind := range []string{"transaction.begin", "transaction.commit", "transaction.rollback"} {
		if subjects[kind] == "" {
			t.Fatalf("missing %s fact: %#v", kind, got.Facts)
		}
	}
	for _, fact := range got.Facts {
		if fact.Kind == "transaction.begin" && fact.Subject == subjects[fact.Kind] {
			if !contains(fact.Related, subjects["transaction.commit"]) || !contains(fact.Related, subjects["transaction.rollback"]) {
				t.Fatalf("interprocedural begin does not reference both outcomes: %#v", fact)
			}
		}
		if (fact.Kind == "transaction.commit" || fact.Kind == "transaction.rollback") && !contains(fact.Related, subjects["transaction.begin"]) {
			t.Fatalf("interprocedural %s does not reference its begin: %#v", fact.Kind, fact)
		}
	}
}

func TestBuildLinksMutexLockAndUnlockByReceiver(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"sync\"\nfunc Run(mu *sync.Mutex) { mu.Lock(); defer mu.Unlock() }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	subjects := make(map[string]string)
	for _, fact := range got.Facts {
		if fact.Kind == "lock.acquire" || fact.Kind == "lock.release" {
			subjects[fact.Kind] = fact.Subject
		}
	}
	if subjects["lock.acquire"] == "" || subjects["lock.release"] == "" {
		t.Fatalf("lock facts = %#v, want acquire and release", got.Facts)
	}
	for _, fact := range got.Facts {
		if fact.Kind == "lock.acquire" && fact.Subject == subjects[fact.Kind] && !contains(fact.Related, subjects["lock.release"]) {
			t.Fatalf("lock acquisition does not reference its unlock: %#v", fact)
		}
		if fact.Kind == "lock.release" && fact.Subject == subjects[fact.Kind] && !contains(fact.Related, subjects["lock.acquire"]) {
			t.Fatalf("unlock does not reference its lock: %#v", fact)
		}
	}
}

func TestBuildLinksMutexLockAndUnlockAcrossStaticCalls(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"sync\"\nfunc acquire(mu *sync.Mutex) { mu.Lock() }\nfunc release(mu *sync.Mutex) { mu.Unlock() }\nfunc Run(mu *sync.Mutex) { acquire(mu); release(mu) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var acquire, release *model.Fact
	for index := range got.Facts {
		fact := &got.Facts[index]
		switch fact.Kind {
		case "lock.acquire":
			acquire = fact
		case "lock.release":
			release = fact
		}
	}
	if acquire == nil || release == nil {
		t.Fatalf("lock facts missing: %#v", got.Facts)
	}
	if !contains(acquire.Related, release.Subject) || !contains(release.Related, acquire.Subject) {
		t.Fatalf("interprocedural lock facts are not linked: acquire=%#v release=%#v", acquire, release)
	}
	for _, fact := range []*model.Fact{acquire, release} {
		if fact.Attributes["codepolicy"]["release_guarantee"] != "all_exit_paths" {
			t.Fatalf("cross-function lock pair lacks its interprocedural guarantee: %#v", fact)
		}
	}
}

func TestBuildLeavesInterproceduralLockUnprovenWhenCallerReturnsEarly(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"sync\"\nfunc acquire(mu *sync.Mutex) { mu.Lock() }\nfunc release(mu *sync.Mutex) { mu.Unlock() }\nfunc Run(mu *sync.Mutex, stop bool) { acquire(mu); if stop { return }; release(mu) }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range got.Facts {
		if (fact.Kind == "lock.acquire" || fact.Kind == "lock.release") && fact.Attributes["codepolicy"]["release_guarantee"] != nil {
			t.Fatalf("caller early return received a lock release guarantee: %#v", fact)
		}
	}
}

func TestBuildMatchesRWMutexUnlockByLockMode(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"sync\"\nfunc Run(mu *sync.RWMutex, read bool) { if read { mu.RLock(); defer mu.RUnlock() } else { mu.Lock(); defer mu.Unlock() } }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	acquisitions := make(map[string]string)
	releases := make(map[string]string)
	for _, fact := range got.Facts {
		if fact.Kind != "lock.acquire" && fact.Kind != "lock.release" {
			continue
		}
		mode, ok := fact.Attributes["codepolicy"]["lock_mode"].(string)
		if !ok || (mode != "read" && mode != "write") {
			t.Fatalf("lock fact lost its mode: %#v", fact)
		}
		if fact.Kind == "lock.acquire" {
			acquisitions[mode] = fact.Subject
		} else {
			releases[mode] = fact.Subject
		}
	}
	for _, mode := range []string{"read", "write"} {
		if acquisitions[mode] == "" || releases[mode] == "" {
			t.Fatalf("missing %s lock facts: acquisitions=%v releases=%v", mode, acquisitions, releases)
		}
	}
	for _, fact := range got.Facts {
		if fact.Kind == "lock.acquire" {
			mode := fact.Attributes["codepolicy"]["lock_mode"].(string)
			if !contains(fact.Related, releases[mode]) {
				t.Fatalf("%s lock points to the wrong unlock: %#v", mode, fact)
			}
		}
		if fact.Kind == "lock.release" {
			mode := fact.Attributes["codepolicy"]["lock_mode"].(string)
			if !contains(fact.Related, acquisitions[mode]) {
				t.Fatalf("%s unlock points to the wrong lock: %#v", mode, fact)
			}
		}
	}
}

func TestBuildLinksResourceHandlesAcrossStaticCalls(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"os\"\nfunc openResource(path string) (*os.File, error) { return os.Open(path) }\nfunc closeResource(file *os.File) { _ = file.Close() }\nfunc Run(path string) { file, _ := openResource(path); if file != nil { defer closeResource(file) } }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("Build() returned an invalid model: %v", err)
	}
	var acquire, release string
	for _, fact := range got.Facts {
		switch fact.Kind {
		case "resource.acquire":
			acquire = fact.Subject
		case "resource.release":
			release = fact.Subject
		}
	}
	if acquire == "" || release == "" {
		t.Fatalf("resource facts = acquire %q, release %q; want both", acquire, release)
	}
	for _, fact := range got.Facts {
		if fact.Kind == "resource.acquire" && fact.Subject == acquire && !contains(fact.Related, release) {
			t.Fatalf("interprocedural acquisition does not reference its release: %#v", fact)
		}
		if fact.Kind == "resource.release" && fact.Subject == release && !contains(fact.Related, acquire) {
			t.Fatalf("interprocedural release does not reference its acquisition: %#v", fact)
		}
	}
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	filename := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hasEdge(edges []model.Edge, kind string) bool {
	for _, edge := range edges {
		if edge.Kind == kind {
			return true
		}
	}
	return false
}

func hasNodeKind(nodes map[string]model.Node, kind string) bool {
	for _, node := range nodes {
		if node.Kind == kind {
			return true
		}
	}
	return false
}

func hasCallContext(nodes map[string]model.Node) bool {
	for _, node := range nodes {
		if context, ok := node.Attributes["go"]["call_context"].(string); ok && context != "" {
			return true
		}
	}
	return false
}

func hasFlowKind(edges []model.Edge, kind string) bool {
	for _, edge := range edges {
		if edge.Kind != "flows_to" {
			continue
		}
		if value, ok := edge.Attributes["go"]["control_flow_kind"].(string); ok && value == kind {
			return true
		}
	}
	return false
}

func hasFlowCondition(edges []model.Edge, condition string) bool {
	for _, edge := range edges {
		if edge.Kind != "flows_to" {
			continue
		}
		if value, ok := edge.Attributes["go"]["control_flow_condition"].(string); ok && value == condition {
			return true
		}
	}
	return false
}

func hasDataFlowKind(edges []model.Edge, kind string) bool {
	for _, edge := range edges {
		if edge.Kind != "flows_to" {
			continue
		}
		if value, ok := edge.Attributes["go"]["data_flow_kind"].(string); ok && value == kind {
			return true
		}
	}
	return false
}

func coverageStatusFor(items []model.Coverage, feature string) string {
	for _, item := range items {
		if item.Feature == feature && item.Scope == "repository" {
			return item.Status
		}
	}
	return "missing"
}

func TestBuildLinksDatabaseWriteToTransactionHandle(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport (\"context\"; \"database/sql\")\nfunc Run(db *sql.DB, ctx context.Context) error { tx, err := db.BeginTx(ctx, nil); if err != nil { return err }; defer tx.Rollback(); if _, err := tx.ExecContext(ctx, \"UPDATE accounts SET balance = balance - 1\"); err != nil { return err }; return tx.Commit() }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	var writeFact, beginFact *model.Fact
	for index := range got.Facts {
		fact := &got.Facts[index]
		if fact.Kind == "database.write" {
			writeFact = fact
		}
		if fact.Kind == "transaction.begin" {
			beginFact = fact
		}
	}
	if writeFact == nil || beginFact == nil {
		t.Fatalf("missing database or transaction facts: %#v", got.Facts)
	}
	if writeFact.Attributes["codepolicy"]["transaction_handle_resolution"] != "exact" {
		t.Fatalf("database write transaction handle resolution = %#v", writeFact.Attributes["codepolicy"])
	}
	if writeFact.Attributes["codepolicy"]["ssa_receiver_type"] != "*database/sql.Tx" {
		t.Fatalf("database write receiver type = %#v, want *database/sql.Tx", writeFact.Attributes["codepolicy"])
	}
	if !contains(writeFact.Related, beginFact.Subject) {
		t.Fatalf("database write is not linked to its transaction begin: write=%#v begin=%#v", writeFact, beginFact)
	}
}

func TestBuildDoesNotLinkDatabaseHandleWriteToTransaction(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/app\n\ngo 1.27.4\n")
	write(t, root, "main.go", "package app\nimport \"database/sql\"\nfunc Run(db *sql.DB) { tx, _ := db.Begin(); _, _ = tx.Exec(\"UPDATE users SET active = TRUE\"); _, _ = db.Exec(\"UPDATE accounts SET active = TRUE\") }\n")
	loaded, err := goloader.Load(goloader.Options{Root: root, GOOS: "linux", GOARCH: "amd64", GoVersion: "1.27.4"})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := goanalyzer.Analyze(root, loaded.Packages)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Build(model.Metadata{}, loaded, analysis, goanalyzer.BuildCallGraph(analysis))
	if err != nil {
		t.Fatal(err)
	}
	var beginFact, transactionWrite, databaseWrite *model.Fact
	for index := range got.Facts {
		fact := &got.Facts[index]
		if fact.Kind == "transaction.begin" {
			beginFact = fact
		}
		if fact.Kind != "database.write" {
			continue
		}
		switch fact.Attributes["codepolicy"]["ssa_receiver_type"] {
		case "*database/sql.Tx":
			transactionWrite = fact
		case "*database/sql.DB":
			databaseWrite = fact
		}
	}
	if beginFact == nil || transactionWrite == nil || databaseWrite == nil {
		t.Fatalf("missing transaction or database write facts: %#v", got.Facts)
	}
	if transactionWrite.Attributes["codepolicy"]["transaction_handle_resolution"] != "exact" || !contains(transactionWrite.Related, beginFact.Subject) {
		t.Fatalf("transaction write is not linked to its begin: %#v", transactionWrite)
	}
	if databaseWrite.Attributes["codepolicy"]["transaction_handle_resolution"] != "unresolved" || contains(databaseWrite.Related, beginFact.Subject) {
		t.Fatalf("database handle write was incorrectly linked to a transaction: %#v", databaseWrite)
	}
}
