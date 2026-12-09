package golang

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kimata1007/codepolicy/internal/loader/golang"
)

func TestAnalyzeExtractsTypedDeclarations(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "context"
type Store interface { Find(context.Context, string) (string, error) }
type Entry struct { Name string }
func (e Entry) Get() string { return e.Name }
func Open(context.Context) (*Entry, error) { return nil, nil }
const Version = 1
`)

	result, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Syntax != "complete" || result.Coverage.Types != "complete" {
		t.Fatalf("coverage = %#v; diagnostics = %#v", result.Coverage, result.Diagnostics)
	}
	if len(result.Packages) != 1 || !result.Packages[0].TypeChecked {
		t.Fatalf("packages = %#v, want one type-checked package", result.Packages)
	}
	for name, kind := range map[string]string{"Store": "interface", "Entry": "type", "Name": "field", "Get": "method", "Open": "function", "Version": "const"} {
		if !hasDeclaration(result.Packages[0].Declarations, name, kind) {
			t.Errorf("missing declaration %q of kind %q in %#v", name, kind, result.Packages[0].Declarations)
		}
	}
}

func TestAnalyzeTypeChecksWorkspaceImports(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "shared.go", "package logging\ntype Logger struct{}\nfunc (Logger) Write(string) {}\n")
	writeSource(t, root, "app.go", "package app\nimport \"example.com/shared/logging\"\nfunc Run(l logging.Logger) { l.Write(\"audit\") }\n")

	result, err := Analyze(root, []golang.Package{
		{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}},
		{ImportPath: "example.com/shared/logging", Name: "logging", Files: []string{"shared.go"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Types != "complete" {
		t.Fatalf("coverage = %#v; diagnostics = %#v", result.Coverage, result.Diagnostics)
	}
	for _, pkg := range result.Packages {
		if !pkg.TypeChecked {
			t.Errorf("package %s was not type-checked", pkg.ImportPath)
		}
	}
}

func TestAnalyzeReportsSyntaxErrorsAsPartialCoverage(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "broken.go", "package app\nfunc broken( {\n")
	result, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"broken.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Coverage.Syntax != "partial" || result.Coverage.Types != "partial" {
		t.Fatalf("coverage = %#v, want partial syntax and types", result.Coverage)
	}
	if len(result.Diagnostics) == 0 || result.Diagnostics[0].Code != "syntax_error" {
		t.Fatalf("diagnostics = %#v, want syntax_error", result.Diagnostics)
	}
}

func TestBuildCallGraphResolvesStaticAndRecordsDynamicCalls(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "fmt"
type Service interface { Do() }
type worker struct{}
func (worker) Do() {}
func helper() {}
func Run(service Service, callback func()) {
    helper()
    fmt.Println("event")
    service.Do()
    callback()
    go helper()
    defer helper()
    _ = func() { helper() }
}
func Start() { Run(worker{}, func() { helper() }) }
func Missing(callback func()) { callback() }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildCallGraph(analysis)
	if len(graph.Calls) < 7 {
		t.Fatalf("calls = %#v, want syntax calls plus SSA-resolved targets", graph.Calls)
	}
	if graph.Coverage != "partial" {
		t.Fatalf("coverage = %q, want partial for dynamic dispatch", graph.Coverage)
	}
	want := map[string]string{
		"direct:exact":       "helper",
		"direct:external":    "fmt.Println",
		"interface:possible": "Do",
		"dynamic:unknown":    "",
		"go:exact":           "helper",
		"defer:exact":        "helper",
	}
	seen := map[string]bool{}
	for _, call := range graph.Calls {
		key := call.Kind + ":" + call.Resolution
		if expected, ok := want[key]; ok {
			if expected == "" || strings.Contains(call.Target, expected) {
				seen[key] = true
			}
		}
	}
	for key := range want {
		if !seen[key] {
			t.Errorf("call graph is missing %s", key)
		}
	}
	foundClosure := false
	foundInterfaceTarget := false
	foundResolvedCallback := false
	foundUnknownCallback := false
	for _, call := range graph.Calls {
		if strings.Contains(call.Caller, "#literal:") && strings.Contains(call.Target, "helper") {
			foundClosure = true
		}
		if call.Kind == "interface" && strings.Contains(call.Target, "worker.Do") && call.Resolution == "possible" {
			foundInterfaceTarget = true
		}
		if strings.Contains(call.Caller, ":function:Run") && strings.Contains(call.Target, "#literal:") && call.Resolution == "exact" {
			foundResolvedCallback = true
		}
		if strings.Contains(call.Caller, ":function:Missing") && call.Resolution == "unknown" {
			foundUnknownCallback = true
		}
	}
	if !foundClosure {
		t.Fatalf("call graph omitted closure body calls: %#v", graph.Calls)
	}
	if !foundInterfaceTarget {
		t.Fatalf("call graph omitted CHA interface targets: %#v", graph.Calls)
	}
	if !foundResolvedCallback {
		t.Fatalf("call graph omitted the statically resolvable function-value target: %#v", graph.Calls)
	}
	if !foundUnknownCallback {
		t.Fatalf("call graph omitted unresolved function-value evidence: %#v", graph.Calls)
	}
}

func TestBuildCallGraphResolvesOnlySafeNetworkDestinationHosts(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "net/http"
func RequestKnown() { _, _ = http.Get("https://api.example.com/v1?token=private") }
func RequestDynamic(endpoint string) { _, _ = http.Get(endpoint) }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	calls := BuildCallGraph(analysis).Calls
	var known, dynamic bool
	for _, call := range calls {
		if !strings.HasSuffix(call.Target, ".Get") {
			continue
		}
		if strings.Contains(call.Caller, ":function:RequestKnown") {
			known = call.Destination == "api.example.com" && call.DestinationResolution == "exact"
		}
		if strings.Contains(call.Caller, ":function:RequestDynamic") {
			dynamic = call.Destination == "" && call.DestinationResolution == "unknown"
		}
	}
	if !known || !dynamic {
		t.Fatalf("network calls = %#v; want exact hostname for constant URL and unknown destination for dynamic URL", calls)
	}
}

func TestBuildCallGraphExtractsHTTPClientMethodAndPath(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "net/http"
func Request() { _, _ = http.Get("https://api.example.com/v1/items?token=private") }
func Dynamic(endpoint string) { _, _ = http.Post(endpoint, "application/json", nil) }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	var known, dynamic bool
	for _, call := range BuildCallGraph(analysis).Calls {
		if !strings.HasSuffix(call.Target, ".Get") && !strings.HasSuffix(call.Target, ".Post") {
			continue
		}
		if strings.Contains(call.Caller, ":function:Request") {
			known = call.RequestMethod == "GET" && call.RequestPath == "/v1/items" && call.RequestResolution == "exact"
		}
		if strings.Contains(call.Caller, ":function:Dynamic") {
			dynamic = call.RequestMethod == "POST" && call.RequestPath == "" && call.RequestResolution == "unknown"
		}
	}
	if !known || !dynamic {
		t.Fatalf("HTTP request metadata = %#v; want sanitized exact method/path and unknown dynamic URL", BuildCallGraph(analysis).Calls)
	}
}

func TestBuildCallGraphExtractsResolvedNetHTTPRoutes(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "net/http"
func listItems(http.ResponseWriter, *http.Request) {}
func Auth(handler func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) { return handler }
func Register() {
	http.HandleFunc("GET /items/{id}", listItems)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /mux", listItems)
	http.HandleFunc("BREW /coffee", listItems)
	http.HandleFunc("/converted", http.HandlerFunc(listItems))
	http.HandleFunc("/wrapped", Auth(listItems))
	pattern := "/dynamic"
	http.HandleFunc(pattern, listItems)
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	calls := BuildCallGraph(analysis).Calls
	var known, methodRoute, custom, converted, wrapped, dynamic bool
	for _, call := range calls {
		if call.RouteResolution == "" {
			continue
		}
		if call.RoutePath == "/items/{id}" {
			known = call.RouteMethod == "GET" && call.RouteHandlerResolution == "exact" && strings.Contains(call.RouteHandler, ":function:listItems")
		}
		if call.RoutePath == "/mux" {
			methodRoute = call.RouteMethod == "GET" && call.RouteResolution == "exact" && call.RouteHandlerResolution == "exact"
		}
		if call.RouteResolution == "unknown" {
			dynamic = call.RoutePath == "" && call.RouteHandlerResolution == "unknown"
		}
		if call.RouteMethod == "BREW" && call.RoutePath == "/coffee" {
			custom = call.RouteResolution == "exact"
		}
		if call.RoutePath == "/converted" {
			converted = call.RouteResolution == "exact" && call.RouteHandlerResolution == "exact" && strings.Contains(call.RouteHandler, ":function:listItems")
		}
		if call.RoutePath == "/wrapped" {
			wrapped = call.RouteResolution == "exact" && call.RouteHandlerResolution == "unknown" && call.RouteHandler == ""
		}
	}
	if !known || !methodRoute || !custom || !converted || !wrapped || !dynamic {
		t.Fatalf("HTTP routes = %#v; want exact constant route and unknown dynamic pattern", calls)
	}
}

func TestBuildCallGraphExtractsHTTPResponseStatusCertainty(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "net/http"
func Respond(w http.ResponseWriter, r *http.Request, status int) {
	w.WriteHeader(http.StatusForbidden)
	http.Error(w, "private message", http.StatusUnauthorized)
	http.Redirect(w, r, "/", http.StatusFound)
	http.NotFound(w, r)
	w.WriteHeader(status)
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	calls := BuildCallGraph(analysis).Calls
	want := map[string]int64{"WriteHeader": 403, "Error": 401, "Redirect": 302, "NotFound": 404}
	var dynamic bool
	for _, call := range calls {
		if !strings.HasPrefix(call.Target, "net/http.") {
			continue
		}
		symbol := call.Target[strings.LastIndexByte(call.Target, '.')+1:]
		if status, ok := want[symbol]; ok && call.ResponseResolution == "exact" && call.ResponseStatus == status {
			delete(want, symbol)
		}
		if symbol == "WriteHeader" && call.ResponseResolution == "unknown" && call.ResponseStatus == 0 {
			dynamic = true
		}
	}
	if len(want) != 0 || !dynamic {
		t.Fatalf("HTTP response calls = %#v; missing exact statuses %v or dynamic unknown", calls, want)
	}
}

func TestAnalyzeRejectsSourcePathsOutsideRoot(t *testing.T) {
	root := t.TempDir()
	if _, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"../outside.go"}}}); err == nil {
		t.Fatal("Analyze() accepted a source path outside the repository root")
	}
}

func TestBuildCallGraphDoesNotTreatBuiltinsAsExternalFunctions(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Count(values []int) int { return len(values) }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildCallGraph(analysis)
	if graph.Coverage != "complete" || len(graph.Calls) != 0 {
		t.Fatalf("built-in call graph coverage=%q calls=%#v, want complete with no external target", graph.Coverage, graph.Calls)
	}
}

func TestBuildDataFlowRecordsSSAUsesAndDefinitionsDeterministically(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Copy(input int) int {
	value := input + 1
	return value
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	calls := BuildCallGraph(analysis)
	first := BuildDataFlow(analysis, calls)
	second := BuildDataFlow(analysis, calls)
	if first.Coverage != "partial" || !reflect.DeepEqual(first, second) {
		t.Fatalf("data-flow coverage=%q deterministic=%t", first.Coverage, reflect.DeepEqual(first, second))
	}
	var parameterID string
	for _, value := range first.Values {
		if value.Kind == "parameter" && value.Function != "" {
			parameterID = value.ID
			break
		}
	}
	var parameterUsed, valueDefined bool
	for _, edge := range first.Edges {
		if edge.From == parameterID && edge.Kind == "value.use" {
			parameterUsed = true
		}
		if edge.Kind == "value.definition" {
			valueDefined = true
		}
	}
	if parameterID == "" || !parameterUsed || !valueDefined {
		t.Fatalf("SSA data-flow values=%#v edges=%#v; want parameter uses and result definitions", first.Values, first.Edges)
	}
	if len(first.Diagnostics) == 0 || first.Diagnostics[0].Code != "data_flow_interprocedural_unmodeled" {
		t.Fatalf("data-flow diagnostics = %#v, want explicit unsupported-scope diagnostic", first.Diagnostics)
	}
}

func TestBuildDataFlowLinksStaticCallArgumentsAndReturns(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Caller(input int) int { return increment(input) }
func increment(value int) int { return value + 1 }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	declarations := map[string]string{}
	for _, declaration := range analysis.Packages[0].Declarations {
		declarations[declaration.Name] = declaration.ID
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	functionsByValue := map[string]string{}
	for _, value := range graph.Values {
		functionsByValue[value.ID] = value.Function
	}
	var argumentLinked, returnLinked bool
	for _, edge := range graph.Edges {
		if edge.Kind == "argument" && functionsByValue[edge.From] == declarations["Caller"] && functionsByValue[edge.To] == declarations["increment"] {
			argumentLinked = true
		}
		if edge.Kind == "return" && functionsByValue[edge.From] == declarations["increment"] && functionsByValue[edge.To] == declarations["Caller"] {
			returnLinked = true
		}
	}
	if !argumentLinked || !returnLinked {
		t.Fatalf("static call propagation argument=%t return=%t; values=%#v edges=%#v", argumentLinked, returnLinked, graph.Values, graph.Edges)
	}
}

func TestBuildDataFlowLinksFunctionLocalFieldStoresAndLoads(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
type Record struct { Name string }
func Copy() string {
	var record Record
	record.Name = "value"
	return record.Name
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	var fieldID string
	for _, value := range graph.Values {
		if value.Kind == "field" && value.Function != "" {
			fieldID = value.ID
			break
		}
	}
	var stored, loaded bool
	for _, edge := range graph.Edges {
		if edge.Kind == "field.store" && edge.To == fieldID {
			stored = true
		}
		if edge.Kind == "field.load" && edge.From == fieldID {
			loaded = true
		}
	}
	if fieldID == "" || !stored || !loaded {
		t.Fatalf("field flow id=%q store=%t load=%t; values=%#v edges=%#v", fieldID, stored, loaded, graph.Values, graph.Edges)
	}
}

func TestBuildDataFlowFollowsStackPointerAliasesToFields(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
type Record struct { Name string }
func Copy() string {
	var record Record
	var alias *Record
	alias = &record
	alias.Name = "value"
	return record.Name
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	storedCells := map[string]bool{}
	loadedCells := map[string]bool{}
	for _, edge := range graph.Edges {
		if edge.Kind == "field.store" {
			storedCells[edge.To] = true
		}
		if edge.Kind == "field.load" {
			loadedCells[edge.From] = true
		}
	}
	for cell := range storedCells {
		if loadedCells[cell] {
			return
		}
	}
	t.Fatalf("field stores=%#v loads=%#v; want pointer alias store and direct load to share a local field cell", storedCells, loadedCells)
}

func TestBuildDataFlowLinksFieldsAcrossStaticPointerArguments(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
type Record struct { Name string }
func SetName(record *Record, name string) { record.Name = name }
func ReadName() string {
	var record Record
	SetName(&record, "value")
	return record.Name
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	fields := map[string]DataFlowValue{}
	for _, value := range graph.Values {
		if value.Kind == "field" {
			fields[value.ID] = value
		}
	}
	var callerCell, calleeCell string
	for _, edge := range graph.Edges {
		if edge.Kind != "field.alias" {
			continue
		}
		from, fromOK := fields[edge.From]
		to, toOK := fields[edge.To]
		if fromOK && toOK && strings.Contains(from.Function, ":function:SetName") && strings.Contains(to.Function, ":function:ReadName") {
			calleeCell, callerCell = edge.From, edge.To
			break
		}
	}
	var calleeStore, callerLoad bool
	for _, edge := range graph.Edges {
		if edge.Kind == "field.store" && edge.To == calleeCell {
			calleeStore = true
		}
		if edge.Kind == "field.load" && edge.From == callerCell {
			callerLoad = true
		}
	}
	if callerCell == "" || calleeCell == "" || !calleeStore || !callerLoad {
		t.Fatalf("pointer argument field flow caller=%q callee=%q store=%t load=%t; values=%#v edges=%#v", callerCell, calleeCell, calleeStore, callerLoad, graph.Values, graph.Edges)
	}
}

func TestBuildDataFlowLinksFieldsAcrossStaticPointerReturns(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
type Record struct { Name string }
func NewRecord() *Record {
	record := new(Record)
	record.Name = "value"
	return record
}
func ReadName() string { return NewRecord().Name }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	fields := map[string]DataFlowValue{}
	for _, value := range graph.Values {
		if value.Kind == "field" {
			fields[value.ID] = value
		}
	}
	var callerCell, calleeCell string
	for _, edge := range graph.Edges {
		if edge.Kind != "field.alias" {
			continue
		}
		from, fromOK := fields[edge.From]
		to, toOK := fields[edge.To]
		if fromOK && toOK && strings.Contains(from.Function, ":function:NewRecord") && strings.Contains(to.Function, ":function:ReadName") {
			calleeCell, callerCell = edge.From, edge.To
			break
		}
	}
	var calleeStore, callerLoad bool
	for _, edge := range graph.Edges {
		if edge.Kind == "field.store" && edge.To == calleeCell {
			calleeStore = true
		}
		if edge.Kind == "field.load" && edge.From == callerCell {
			callerLoad = true
		}
	}
	if callerCell == "" || calleeCell == "" || !calleeStore || !callerLoad {
		t.Fatalf("pointer return field flow caller=%q callee=%q store=%t load=%t; values=%#v edges=%#v", callerCell, calleeCell, calleeStore, callerLoad, graph.Values, graph.Edges)
	}
}

func TestBuildDataFlowLinksClosureCaptureValues(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func ReadCaptured(input string) string {
	read := func() string { return input }
	return read()
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	values := map[string]DataFlowValue{}
	for _, value := range graph.Values {
		values[value.ID] = value
	}
	var capture bool
	storedCells, loadedCells := map[string]bool{}, map[string]bool{}
	aliases := map[string]map[string]bool{}
	for _, edge := range graph.Edges {
		if edge.Kind == "closure.capture" && values[edge.From].Type == "*string" && values[edge.To].Kind == "free_variable" && values[edge.To].Type == "*string" {
			capture = true
		}
		if edge.Kind == "memory.store" {
			storedCells[edge.To] = true
		}
		if edge.Kind == "memory.alias" {
			if aliases[edge.From] == nil {
				aliases[edge.From] = map[string]bool{}
			}
			aliases[edge.From][edge.To] = true
		}
		if edge.Kind == "memory.load" {
			loadedCells[edge.From] = true
		}
	}
	var linkedStoreAndLoad bool
	for callerCell := range storedCells {
		for calleeCell := range aliases[callerCell] {
			linkedStoreAndLoad = linkedStoreAndLoad || loadedCells[calleeCell]
		}
	}
	if !capture || !linkedStoreAndLoad {
		t.Fatalf("closure capture=%t linked memory store-load=%t; edges=%#v values=%#v", capture, linkedStoreAndLoad, graph.Edges, graph.Values)
	}
}

func TestBuildDataFlowLinksMemoryAcrossStaticPointerArgumentsAndReturns(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Write(target *string, input string) { *target = input }
func Create(input string) *string {
	value := new(string)
	*value = input
	return value
}
func Read(target *string) string { return *target }
func Through(input string) string {
	value := Create(input)
	Write(value, input)
	return Read(value)
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	values := map[string]DataFlowValue{}
	for _, value := range graph.Values {
		values[value.ID] = value
	}
	aliases := map[string]map[string]bool{}
	for _, edge := range graph.Edges {
		if edge.Kind != "memory.alias" {
			continue
		}
		if aliases[edge.From] == nil {
			aliases[edge.From] = map[string]bool{}
		}
		aliases[edge.From][edge.To] = true
	}
	for _, functionName := range []string{"Create", "Write", "Read"} {
		var linked bool
		for from, targets := range aliases {
			for to := range targets {
				fromFunction, toFunction := values[from].Function, values[to].Function
				linked = linked || (strings.Contains(fromFunction, ":function:"+functionName) && strings.Contains(toFunction, ":function:Through"))
				linked = linked || (strings.Contains(toFunction, ":function:"+functionName) && strings.Contains(fromFunction, ":function:Through"))
			}
		}
		if !linked {
			t.Fatalf("memory alias for %s and Through is missing; edges=%#v values=%#v", functionName, graph.Edges, graph.Values)
		}
	}
	var hasStore, hasLoad bool
	for _, edge := range graph.Edges {
		hasStore = hasStore || edge.Kind == "memory.store"
		hasLoad = hasLoad || edge.Kind == "memory.load"
	}
	if !hasStore || !hasLoad {
		t.Fatalf("memory store=%t load=%t; edges=%#v", hasStore, hasLoad, graph.Edges)
	}
}

func TestBuildDataFlowLinksControlFlowValueMerges(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Choose(flag bool, left, right string) string {
	selected := left
	if flag {
		selected = right
	}
	return selected
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	for _, edge := range graph.Edges {
		if edge.Kind == "value.merge" {
			return
		}
	}
	t.Fatalf("data-flow edges = %#v, want SSA phi input-to-merge edges", graph.Edges)
}

func TestBuildDataFlowMarksValueTransformations(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Add(input int) int { return input + 1 }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	kinds := map[string]string{}
	for _, value := range graph.Values {
		kinds[value.ID] = value.Kind
	}
	for _, edge := range graph.Edges {
		if edge.Kind == "value.transform" && kinds[edge.From] == "parameter" && kinds[edge.To] == "instruction_result" {
			return
		}
	}
	t.Fatalf("data-flow edges=%#v values=%#v, want parameter-to-operation transformation edges", graph.Edges, graph.Values)
}

func TestBuildDataFlowTracksExternalCallsAndUnaryTransformations(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "strings"
func Normalize(input string) string { return strings.TrimSpace(input) }
func Negate(input int) int { return -input }
type Normalizer interface { Normalize(string) string }
func Invoke(normalizer Normalizer, input string) string { return normalizer.Normalize(input) }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	values := map[string]DataFlowValue{}
	for _, value := range graph.Values {
		values[value.ID] = value
	}
	for _, functionName := range []string{"Normalize", "Negate"} {
		var propagated bool
		for _, edge := range graph.Edges {
			from, fromOK := values[edge.From]
			to, toOK := values[edge.To]
			if edge.Kind == "value.transform" && fromOK && toOK && from.Kind == "parameter" && to.Kind == "instruction_result" && strings.Contains(from.Function, ":function:"+functionName) && strings.Contains(to.Function, ":function:"+functionName) {
				propagated = true
				break
			}
		}
		if !propagated {
			t.Fatalf("value transformation for %s is missing; edges=%#v values=%#v", functionName, graph.Edges, graph.Values)
		}
	}
	codes := map[string]bool{}
	for _, diagnostic := range graph.Diagnostics {
		codes[diagnostic.Code] = true
	}
	if !codes["data_flow_external_call_effects_unmodeled"] || !codes["data_flow_unresolved_dispatch"] {
		t.Fatalf("data-flow diagnostics = %#v, want external-effect and unresolved-dispatch limits", graph.Diagnostics)
	}
}

func TestBuildDataFlowLinksMultipleCallResults(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Caller(input int) (int, error) {
	value, err := pair(input)
	return value, err
}
func pair(value int) (int, error) { return value + 1, nil }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	declarations := map[string]string{}
	for _, declaration := range analysis.Packages[0].Declarations {
		declarations[declaration.Name] = declaration.ID
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	functionsByValue := map[string]string{}
	for _, value := range graph.Values {
		functionsByValue[value.ID] = value.Function
	}
	returnEdges := 0
	for _, edge := range graph.Edges {
		if edge.Kind == "return" && functionsByValue[edge.From] == declarations["pair"] && functionsByValue[edge.To] == declarations["Caller"] {
			returnEdges++
		}
	}
	if returnEdges != 2 {
		t.Fatalf("resolved multi-result return edges = %d, want 2; values=%#v edges=%#v", returnEdges, graph.Values, graph.Edges)
	}
}

func TestBuildDependencyGraphClassifiesAndRetainsUnresolvedImports(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app/app.go", `package app
import (
	"fmt"
	"example.com/repo/lib"
	"example.com/missing"
)
func Use() { fmt.Println("x"); lib.Call(); missing.Call() }
`)
	writeSource(t, root, "lib/lib.go", `package lib
func Call() {}
`)
	analysis, err := Analyze(root, []golang.Package{
		{ImportPath: "example.com/repo/app", Name: "app", Files: []string{"app/app.go"}},
		{ImportPath: "example.com/repo/lib", Name: "lib", Files: []string{"lib/lib.go"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.DependencyCoverage != "partial" {
		t.Fatalf("dependency coverage = %q, want partial for an unresolved import", analysis.DependencyCoverage)
	}
	want := map[string]string{
		"fmt":                  "external",
		"example.com/repo/lib": "internal",
		"example.com/missing":  "unresolved",
	}
	for target, resolution := range want {
		found := false
		for _, dependency := range analysis.Dependencies {
			if dependency.From == "example.com/repo/app" && dependency.To == target {
				found = true
				if dependency.Resolution != resolution {
					t.Errorf("%s resolution = %q, want %q", target, dependency.Resolution, resolution)
				}
				if dependency.File != "app/app.go" || dependency.Line == 0 {
					t.Errorf("%s source evidence = %#v", target, dependency)
				}
			}
		}
		if !found {
			t.Errorf("dependency graph is missing %s", target)
		}
	}
}

func TestBuildDependencyGraphReportsIndirectExternalDependencies(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app/app.go", `package app
import "example.com/repo/lib"
func Use() { lib.Call() }
`)
	writeSource(t, root, "lib/lib.go", `package lib
import "fmt"
func Call() { fmt.Println("x") }
`)
	analysis, err := Analyze(root, []golang.Package{
		{ImportPath: "example.com/repo/app", Name: "app", Files: []string{"app/app.go"}},
		{ImportPath: "example.com/repo/lib", Name: "lib", Files: []string{"lib/lib.go"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, dependency := range analysis.Dependencies {
		if dependency.From != "example.com/repo/app" || dependency.To != "fmt" {
			continue
		}
		found = true
		if dependency.Direct || dependency.Resolution != "external" {
			t.Errorf("dependency = %#v, want indirect external edge", dependency)
		}
		if len(dependency.Path) != 3 || dependency.Path[1] != "example.com/repo/lib" {
			t.Errorf("dependency path = %#v, want app -> lib -> fmt", dependency.Path)
		}
		if len(dependency.Hops) != 2 || dependency.Hops[1].File != "lib/lib.go" {
			t.Errorf("dependency hops = %#v, want both source import locations", dependency.Hops)
		}
	}
	if !found {
		t.Fatalf("dependencies = %#v, want an app -> fmt transitive edge", analysis.Dependencies)
	}
}

func TestBuildControlFlowPreservesBranchesLoopsAndReturns(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Run(values []int, enabled bool) {
	defer flush()
	for _, value := range values {
		if enabled && value > 0 {
			continue
		}
		if value < 0 {
			return
		}
	}
	_ = func() { flush() }
}
func flush() {}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	callGraph := BuildCallGraph(analysis)
	graph := BuildControlFlow(analysis, callGraph)
	for _, diagnostic := range graph.Diagnostics {
		if diagnostic.Code == "control_flow_defer_execution_approximate" {
			t.Fatalf("unconditional defer was marked approximate: %#v", graph.Diagnostics)
		}
	}
	if len(graph.Functions) != 3 {
		t.Fatalf("functions = %#v, want Run, flush, and one function literal", graph.Functions)
	}
	if len(graph.Edges) == 0 {
		t.Fatal("control-flow graph has no edges")
	}
	var hasLoopBody, hasLoopExit, hasBranch, hasReturn, hasDefer, hasDeferRun, hasLiteral, hasCallTarget, hasCallReturn, hasDeferTarget, hasDeferReturn bool
	for _, function := range graph.Functions {
		if strings.Contains(function.ID, "#literal:") {
			hasLiteral = true
		}
	}
	for _, block := range graph.Blocks {
		for _, action := range block.Actions {
			switch action {
			case "return":
				hasReturn = true
			case "defer":
				hasDefer = true
			case "defer.run":
				hasDeferRun = true
			}
		}
	}
	for _, edge := range graph.Edges {
		switch edge.Kind {
		case "loop.body":
			hasLoopBody = true
		case "loop.exit":
			hasLoopExit = true
		case "branch.true", "branch.false":
			hasBranch = true
		case "call.target":
			hasCallTarget = true
		case "call.return":
			hasCallReturn = true
		case "defer.target":
			hasDeferTarget = true
		case "defer.return":
			hasDeferReturn = true
		}
	}
	if !hasLoopBody || !hasLoopExit || !hasBranch || !hasReturn || !hasDefer || !hasDeferRun || !hasLiteral || !hasCallTarget || !hasCallReturn || !hasDeferTarget || !hasDeferReturn || len(graph.CallSites) == 0 {
		t.Fatalf("CFG lost a required construct: loop-body=%t loop-exit=%t branch=%t return=%t defer=%t defer-run=%t literal=%t call-target=%t call-return=%t defer-target=%t defer-return=%t call-sites=%#v; blocks=%#v edges=%#v", hasLoopBody, hasLoopExit, hasBranch, hasReturn, hasDefer, hasDeferRun, hasLiteral, hasCallTarget, hasCallReturn, hasDeferTarget, hasDeferReturn, graph.CallSites, graph.Blocks, graph.Edges)
	}
}

func TestBuildControlFlowExecutesDefersInLIFOOrder(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Run() {
	defer first()
	defer second()
}
func first() {}
func second() {}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildControlFlow(analysis, BuildCallGraph(analysis))
	functions := map[string]string{}
	for _, declaration := range analysis.Packages[0].Declarations {
		if declaration.Kind == "function" {
			functions[declaration.Name] = declaration.ID
		}
	}
	blocks := map[string]ControlFlowBlock{}
	var runDefers string
	for _, block := range graph.Blocks {
		blocks[block.ID] = block
		if block.Function == functions["Run"] && block.Kind == "ssa.RunDefers" {
			runDefers = block.ID
		}
	}
	if runDefers == "" {
		t.Fatalf("missing RunDefers block: %#v", graph.Blocks)
	}
	var firstEntry, secondEntry string
	for _, edge := range graph.Edges {
		if edge.From == runDefers && edge.Kind == "defer.target" && blocks[edge.To].Function == functions["second"] {
			secondEntry = edge.To
		}
		if edge.Kind == "defer.return" && blocks[edge.From].Function == functions["second"] && blocks[edge.To].Function == functions["first"] {
			firstEntry = edge.To
		}
	}
	if firstEntry == "" || secondEntry == "" {
		t.Fatalf("defer targets from RunDefers = first:%q second:%q; edges=%#v", firstEntry, secondEntry, graph.Edges)
	}
	var secondReturnsToFirst, firstReturnsToCaller bool
	for _, edge := range graph.Edges {
		if edge.Kind != "defer.return" {
			continue
		}
		from, to := blocks[edge.From], blocks[edge.To]
		if from.Function == functions["second"] && edge.To == firstEntry {
			secondReturnsToFirst = true
		}
		if from.Function == functions["first"] && to.Function == functions["Run"] {
			firstReturnsToCaller = true
		}
	}
	if !secondReturnsToFirst || !firstReturnsToCaller {
		t.Fatalf("defer return order is not LIFO: second-to-first=%t first-to-caller=%t edges=%#v", secondReturnsToFirst, firstReturnsToCaller, graph.Edges)
	}
	if graph.Coverage != "complete" {
		t.Fatalf("coverage = %q; diagnostics = %#v, want complete for unconditional non-loop defers", graph.Coverage, graph.Diagnostics)
	}
}

func TestBuildControlFlowMarksConditionalDeferRegistrationPartial(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Run(enabled bool) {
	if enabled {
		defer flush()
	}
}
func flush() {}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildControlFlow(analysis, BuildCallGraph(analysis))
	var hasTarget, hasApproximateDiagnostic bool
	for _, edge := range graph.Edges {
		if edge.Kind == "defer.target" {
			hasTarget = true
		}
	}
	for _, diagnostic := range graph.Diagnostics {
		if diagnostic.Code == "control_flow_defer_execution_approximate" {
			hasApproximateDiagnostic = true
		}
	}
	if !hasTarget || !hasApproximateDiagnostic || graph.Coverage != "partial" {
		t.Fatalf("conditional defer coverage=%q, target=%t diagnostic=%t; diagnostics=%#v edges=%#v", graph.Coverage, hasTarget, hasApproximateDiagnostic, graph.Diagnostics, graph.Edges)
	}
}

func TestBuildControlFlowMarksPanicRecoveryPartial(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Run() {
	defer func() {
		if recover() != nil {
			return
		}
	}()
	panic("failure")
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildControlFlow(analysis, BuildCallGraph(analysis))
	var hasPanicDiagnostic, hasRecoverDiagnostic bool
	for _, diagnostic := range graph.Diagnostics {
		switch diagnostic.Code {
		case "control_flow_panic_recovery_unmodeled":
			hasPanicDiagnostic = true
		case "control_flow_recover_semantics_unmodeled":
			hasRecoverDiagnostic = true
		}
	}
	if graph.Coverage != "partial" || !hasPanicDiagnostic || !hasRecoverDiagnostic {
		t.Fatalf("panic/recover coverage=%q panic-diagnostic=%t recover-diagnostic=%t; diagnostics=%#v", graph.Coverage, hasPanicDiagnostic, hasRecoverDiagnostic, graph.Diagnostics)
	}
}

func TestBuildControlFlowDiagnosesDynamicCallsAndKeepsExternalCallsOpaque(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import "time"
func Run(work func()) {
	work()
	time.Sleep(time.Millisecond)
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	callGraph := BuildCallGraph(analysis)
	graph := BuildControlFlow(analysis, callGraph)
	var hasDynamicDiagnostic, hasExternalDiagnostic bool
	for _, diagnostic := range graph.Diagnostics {
		switch diagnostic.Code {
		case "control_flow_dynamic_call_unresolved":
			hasDynamicDiagnostic = true
		case "control_flow_external_call_unmodeled":
			hasExternalDiagnostic = true
		}
	}
	if graph.Coverage != "partial" || !hasDynamicDiagnostic || hasExternalDiagnostic {
		t.Fatalf("call coverage=%q dynamic-diagnostic=%t external-diagnostic=%t; call graph=%#v diagnostics=%#v", graph.Coverage, hasDynamicDiagnostic, hasExternalDiagnostic, callGraph.Calls, graph.Diagnostics)
	}
}

func TestBuildControlFlowMarksChannelSchedulingPartial(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Run(input <-chan int, output chan<- int) {
	select {
	case value := <-input:
		output <- value
	default:
	}
}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildControlFlow(analysis, BuildCallGraph(analysis))
	var hasChannelDiagnostic bool
	for _, diagnostic := range graph.Diagnostics {
		if diagnostic.Code == "control_flow_channel_scheduling_unmodeled" {
			hasChannelDiagnostic = true
		}
	}
	if graph.Coverage != "partial" || !hasChannelDiagnostic {
		t.Fatalf("channel coverage=%q diagnostic=%t; diagnostics=%#v", graph.Coverage, hasChannelDiagnostic, graph.Diagnostics)
	}
}

func TestBuildControlFlowDiagnosesIncompleteInterfaceDispatch(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
type Worker interface { Work() }
func Serve(worker Worker) { worker.Work() }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	callGraph := BuildCallGraph(analysis)
	graph := BuildControlFlow(analysis, callGraph)
	var hasDispatchDiagnostic bool
	for _, diagnostic := range graph.Diagnostics {
		if diagnostic.Code == "control_flow_dispatch_targets_incomplete" {
			hasDispatchDiagnostic = true
		}
	}
	if graph.Coverage != "partial" || !hasDispatchDiagnostic {
		t.Fatalf("interface call coverage=%q diagnostic=%t; calls=%#v diagnostics=%#v", graph.Coverage, hasDispatchDiagnostic, callGraph.Calls, graph.Diagnostics)
	}
}

func TestBuildControlFlowKeepsProtectedCallUnreachableFromDeniedBranch(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Serve(authorized bool) {
	if !authorized {
		return
	}
	update()
}
func update() {}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildControlFlow(analysis, BuildCallGraph(analysis))
	var serveID, updateID string
	for _, declaration := range analysis.Packages[0].Declarations {
		if declaration.Name == "Serve" {
			serveID = declaration.ID
		}
		if declaration.Name == "update" {
			updateID = declaration.ID
		}
	}
	var serve, update ControlFlowFunction
	for _, function := range graph.Functions {
		if function.ID == serveID {
			serve = function
		}
		if function.ID == updateID {
			update = function
		}
	}
	if serve.SSAEntryBlock == "" || update.SSAEntryBlock == "" {
		t.Fatalf("missing SSA entries: Serve=%#v update=%#v", serve, update)
	}
	blocks := map[string]ControlFlowBlock{}
	for _, block := range graph.Blocks {
		blocks[block.ID] = block
	}
	var deniedBranch string
	for _, block := range graph.Blocks {
		if block.Function != serveID || block.Kind != "ssa.If" {
			continue
		}
		for _, edge := range graph.Edges {
			if edge.From == block.ID && blocks[edge.To].Return {
				deniedBranch = edge.To
			}
		}
	}
	if deniedBranch == "" {
		t.Fatalf("could not find the denied early-return branch in %#v", graph.Edges)
	}
	var protectedCall string
	for _, edge := range graph.Edges {
		if edge.Kind == "call.target" && blocks[edge.To].Function == updateID {
			protectedCall = edge.From
		}
	}
	if protectedCall == "" {
		t.Fatalf("missing in-repository update call edge in %#v", graph.Edges)
	}
	if !controlFlowReachable(graph.Edges, serve.SSAEntryBlock, protectedCall) {
		t.Fatal("authorized execution cannot reach the protected call")
	}
	if controlFlowReachable(graph.Edges, deniedBranch, protectedCall) {
		t.Fatal("denied early-return branch can reach the protected call")
	}
}

func TestBuildControlFlowLabelsErrorReturnPath(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Serve() error {
	value, err := load()
	if err != nil {
		return err
	}
	update(value)
	return nil
}

func load() (string, error) { return "", nil }
func update(string) {}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	callGraph := BuildCallGraph(analysis)
	graph := BuildControlFlow(analysis, callGraph)
	functions := map[string]ControlFlowFunction{}
	blocks := map[string]ControlFlowBlock{}
	for _, function := range graph.Functions {
		functions[function.Name] = function
	}
	for _, block := range graph.Blocks {
		blocks[block.ID] = block
	}
	serve, update := functions["Serve"], functions["update"]
	if serve.ID == "" || update.SSAEntryBlock == "" {
		t.Fatalf("missing function control-flow metadata: %#v", functions)
	}
	var errorReturn string
	for _, edge := range graph.Edges {
		if edge.Condition == "error_non_nil" && blocks[edge.To].Return {
			errorReturn = edge.To
		}
	}
	if errorReturn == "" {
		t.Fatalf("missing labeled non-nil error return edge: %#v", graph.Edges)
	}
	var protectedCall string
	for _, edge := range graph.Edges {
		if edge.Kind == "call.target" && blocks[edge.To].Function == update.ID {
			protectedCall = edge.From
		}
	}
	if protectedCall == "" {
		t.Fatalf("missing update call edge: %#v", graph.Edges)
	}
	if !controlFlowReachable(graph.Edges, serve.SSAEntryBlock, protectedCall) {
		t.Fatal("the successful path cannot reach the protected update call")
	}
	if controlFlowReachable(graph.Edges, errorReturn, protectedCall) {
		t.Fatal("the non-nil error return path can reach the protected update call")
	}
}

func TestBuildControlFlowDominatesErrorBranchLoggingCall(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
import ("errors"; "log")
type Store struct{}
func (s *Store) Save() error { return errors.New("failed") }
func (s *Store) Work() error { if err := s.Save(); err != nil { log.Print(err); return err }; return nil }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildControlFlow(analysis, BuildCallGraph(analysis))
	blocks := make(map[string]ControlFlowBlock, len(graph.Blocks))
	for _, block := range graph.Blocks {
		blocks[block.ID] = block
	}
	var failureSuccessor string
	for _, edge := range graph.Edges {
		if edge.Kind == "branch.true" && edge.Condition == "error_non_nil" {
			failureSuccessor = edge.To
		}
	}
	if failureSuccessor == "" {
		t.Fatal("missing non-nil error branch")
	}
	for _, edge := range graph.Edges {
		if edge.Kind == "dominates" && edge.From == failureSuccessor && blocks[edge.To].Kind == "ssa.Call" {
			return
		}
	}
	t.Fatalf("error failure branch does not dominate its logging call: %#v", graph.Edges)
}

func TestBuildControlFlowKeepsLeafReturnsAtTheirCallSites(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Serve(flag bool) {
	if flag {
		work()
		return
	}
	work()
}
func work() {}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	callGraph := BuildCallGraph(analysis)
	graph := BuildControlFlow(analysis, callGraph)
	functions := map[string]Declaration{}
	for _, declaration := range analysis.Packages[0].Declarations {
		functions[declaration.Name] = declaration
	}
	workID := functions["work"].ID
	var targets, returns []ControlFlowEdge
	contexts := map[string]bool{}
	for _, edge := range graph.Edges {
		if edge.Kind == "call.target" && graphBlock(graph.Blocks, edge.To).Function == workID {
			targets = append(targets, edge)
			context := graphBlock(graph.Blocks, edge.To).CallContext
			if context == "" {
				t.Fatalf("callee target has an invalid call context: edge=%#v block=%#v", edge, graphBlock(graph.Blocks, edge.To))
			}
			contexts[context] = true
		}
	}
	for _, edge := range graph.Edges {
		if edge.Kind == "call.return" && graphBlock(graph.Blocks, edge.From).Function == workID {
			returns = append(returns, edge)
			context := graphBlock(graph.Blocks, edge.From).CallContext
			if context == "" || !contexts[context] {
				t.Fatalf("callee return has no matching call context: edge=%#v block=%#v contexts=%#v", edge, graphBlock(graph.Blocks, edge.From), contexts)
			}
		}
	}
	if len(targets) != 2 || len(returns) != 2 {
		t.Fatalf("call targets/returns = %#v / %#v; want one context-specific edge per call site", targets, returns)
	}
	if len(contexts) != 2 || targets[0].To == targets[1].To || returns[0].From == returns[1].From {
		t.Fatalf("call contexts were shared across sites: targets=%#v returns=%#v", targets, returns)
	}
	for _, target := range targets {
		for _, edge := range graph.Edges {
			if edge.From == target.From && edge.Kind != "call.target" {
				t.Fatalf("exact call site has a bypass edge: call=%#v edge=%#v", target, edge)
			}
		}
	}
}

func TestBuildControlFlowKeepsNestedReturnsAtTheirCallContexts(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
func Serve(flag bool) {
	if flag {
		outer()
		return
	}
	outer()
}
func outer() { inner() }
func inner() {}
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	callGraph := BuildCallGraph(analysis)
	graph := BuildControlFlow(analysis, callGraph)
	functions := map[string]Declaration{}
	for _, declaration := range analysis.Packages[0].Declarations {
		functions[declaration.Name] = declaration
	}
	var outerTargets, outerReturns, innerTargets, innerReturns []ControlFlowEdge
	contexts := map[string]bool{}
	for _, edge := range graph.Edges {
		from := graphBlock(graph.Blocks, edge.From)
		to := graphBlock(graph.Blocks, edge.To)
		switch {
		case edge.Kind == "call.target" && to.Function == functions["outer"].ID:
			outerTargets = append(outerTargets, edge)
			contexts[to.CallContext] = true
		case edge.Kind == "call.return" && from.Function == functions["outer"].ID && from.CallContext != "":
			outerReturns = append(outerReturns, edge)
		case edge.Kind == "call.target" && from.Function == functions["outer"].ID && to.Function == functions["inner"].ID:
			innerTargets = append(innerTargets, edge)
		case edge.Kind == "call.return" && from.Function == functions["inner"].ID && from.CallContext != "":
			innerReturns = append(innerReturns, edge)
		}
	}
	if len(outerTargets) != 2 || len(outerReturns) != 2 || len(contexts) != 2 {
		t.Fatalf("outer call contexts = targets %#v, returns %#v, contexts %#v", outerTargets, outerReturns, contexts)
	}
	if len(innerTargets) != 3 || len(innerReturns) != 3 {
		t.Fatalf("nested call contexts = targets %#v, returns %#v", innerTargets, innerReturns)
	}
	for _, edge := range innerTargets {
		if graphBlock(graph.Blocks, edge.To).CallContext == "" {
			t.Fatalf("nested target has no call context: %#v", edge)
		}
	}
	if graph.Coverage != "complete" {
		t.Fatalf("coverage = %q; diagnostics = %#v, want complete bounded call contexts", graph.Coverage, graph.Diagnostics)
	}
}

func graphBlock(blocks []ControlFlowBlock, id string) ControlFlowBlock {
	for _, block := range blocks {
		if block.ID == id {
			return block
		}
	}
	return ControlFlowBlock{}
}

func controlFlowReachable(edges []ControlFlowEdge, from, to string) bool {
	if from == to {
		return true
	}
	adjacency := map[string][]string{}
	for _, edge := range edges {
		adjacency[edge.From] = append(adjacency[edge.From], edge.To)
	}
	seen := map[string]bool{from: true}
	queue := []string{from}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, next := range adjacency[current] {
			if next == to {
				return true
			}
			if seen[next] {
				continue
			}
			seen[next] = true
			queue = append(queue, next)
		}
	}
	return false
}

func writeSource(t *testing.T, root, name, source string) {
	t.Helper()
	filename := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hasDeclaration(declarations []Declaration, name, kind string) bool {
	for _, declaration := range declarations {
		if declaration.Name == name && declaration.Kind == kind && declaration.Type != "" {
			return true
		}
	}
	return false
}

func TestBuildDataFlowTracksDirectParameterCallArguments(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", "package app\nfunc Validate(input string) {}\ntype DB struct{}\nfunc (*DB) ExecContext(_ any, _ string, _ ...any) {}\nfunc Update(input string, db *DB) {\n\tValidate(input)\n\tdb.ExecContext(nil, \"UPDATE records SET value = ?\", input)\n}\n")
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	graph := BuildDataFlow(analysis, BuildCallGraph(analysis))
	var inputID string
	for _, value := range graph.Values {
		if value.Kind == "parameter" && strings.Contains(value.Function, "Update") && value.Type == "string" {
			inputID = value.ID
			break
		}
	}
	if inputID == "" {
		t.Fatalf("Update input parameter was not extracted: %#v", graph.Values)
	}
	matchedCalls := 0
	for _, edge := range graph.Edges {
		if edge.Kind == "direct_call_argument" && edge.From == inputID {
			matchedCalls++
		}
	}
	if matchedCalls != 2 {
		t.Fatalf("direct call argument edges from input=%d, want validator and variadic database call; edges=%#v", matchedCalls, graph.Edges)
	}
}

func TestExtractTLSVerificationConfigurations(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", "package app\nimport \"crypto/tls\"\nfunc Unsafe() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }\nfunc Safe() *tls.Config { return &tls.Config{InsecureSkipVerify: false} }\nfunc Dynamic(enabled bool) *tls.Config { return &tls.Config{InsecureSkipVerify: enabled} }\nfunc Assigned(config *tls.Config) { config.InsecureSkipVerify = true }\n")
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	configurations := ExtractTLSVerificationConfigurations(analysis)
	if len(configurations) != 4 {
		t.Fatalf("TLS verification configurations=%#v, want four source settings", configurations)
	}
	got := map[string]TLSVerificationConfiguration{}
	for _, configuration := range configurations {
		name := strings.TrimPrefix(configuration.Function, "app.go:")
		got[name] = configuration
	}
	if !got["3:function:Unsafe"].Enabled || got["3:function:Unsafe"].Resolution != "exact" {
		t.Fatalf("unsafe TLS configuration=%#v", got)
	}
	if got["4:function:Safe"].Enabled || got["4:function:Safe"].Resolution != "exact" {
		t.Fatalf("safe TLS configuration=%#v", got)
	}
	if got["5:function:Dynamic"].Resolution != "unknown" {
		t.Fatalf("dynamic TLS configuration=%#v", got)
	}
	if !got["6:function:Assigned"].Enabled || got["6:function:Assigned"].Resolution != "exact" {
		t.Fatalf("assigned TLS configuration=%#v", got)
	}
}

func TestExtractObjectConstructions(t *testing.T) {
	root := t.TempDir()
	writeSource(t, root, "app.go", `package app
type Refund struct { Amount int }
func NewRefund() *Refund { return &Refund{} }
func Process() { _ = NewRefund(); _ = new(Refund); _ = Refund{} }
`)
	analysis, err := Analyze(root, []golang.Package{{ImportPath: "example.com/app", Name: "app", Files: []string{"app.go"}}})
	if err != nil {
		t.Fatal(err)
	}
	constructions := ExtractObjectConstructions(analysis)
	if len(constructions) != 4 {
		t.Fatalf("found %d object constructions, want two literals, one factory call, and one new expression", len(constructions))
	}
	counts := map[string]int{}
	for _, construction := range constructions {
		counts[construction.Kind]++
		if construction.TypeName != "Refund" || construction.TypePackage != "example.com/app" || construction.TypeDeclarationID == "" {
			t.Errorf("construction has incomplete target type identity: %#v", construction)
		}
	}
	if counts["literal"] != 2 || counts["factory_call"] != 1 || counts["new"] != 1 {
		t.Fatalf("construction kinds = %#v", counts)
	}
}
