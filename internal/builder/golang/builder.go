Warning: truncated output (original token count: 14304)
Total output lines: 1499

// Package golang converts Go loader and analyzer output into the public,
// language-neutral System Model.
package golang

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	goanalyzer "github.com/kimata1007/codepolicy/internal/analyzer/golang"
	goloader "github.com/kimata1007/codepolicy/internal/loader/golang"
	gosemantic "github.com/kimata1007/codepolicy/internal/semantic/golang"
	"github.com/kimata1007/codepolicy/pkg/model"
)

type handleOperationNode struct {
	kind     string
	ssaID    string
	node     string
	mode     string
	callKind string
}

// Build combines repository, syntax, type, dependency, and call-graph results.
// Features without an implementation are explicitly marked unsupported.
func Build(metadata model.Metadata, repository goloader.Result, analysis goanalyzer.Analysis, calls goanalyzer.CallGraph) (model.Model, error) {
	controlFlow := goanalyzer.BuildControlFlow(analysis, calls)
	dataFlow := goanalyzer.BuildDataFlow(analysis, calls)
	if metadata.SchemaVersion == "" {
		metadata.SchemaVersion = model.SchemaVersion
	} else if metadata.SchemaVersion != model.SchemaVersion {
		return model.Model{}, fmt.Errorf("unsupported System Model schema version %q", metadata.SchemaVersion)
	}
	if metadata.Generator.Name == "" {
		metadata.Generator.Name = "codepolicy"
	}
	if metadata.Generator.Version == "" {
		metadata.Generator.Version = "0.1.0-dev"
	}
	if metadata.Repository.Root == "" {
		metadata.Repository.Root = "."
	}
	if len(metadata.Languages) == 0 {
		metadata.Languages = []string{"go"}
	} else if !contains(metadata.Languages, "go") {
		metadata.Languages = append(metadata.Languages, "go")
	}
	if metadata.AnalysisConditions == nil {
		metadata.AnalysisConditions = map[string]any{
			"goos":       repository.Conditions.GOOS,
			"goarch":     repository.Conditions.GOARCH,
			"go_version": repository.Conditions.GoVersion,
			"build_tags": append([]string(nil), repository.Conditions.BuildTags...),
		}
	}

	result := model.Model{
		Metadata:    metadata,
		Nodes:       map[string]model.Node{},
		Edges:       []model.Edge{},
		Facts:       []model.Fact{},
		Evidence:    map[string]model.Evidence{},
		Coverage:    []model.Coverage{},
		Diagnostics: []model.Diagnostic{},
	}
	packageIDs := map[string]string{}
	symbolIDs := map[string]string{}
	fileIDs := map[string]string{}

	addNodeWithKey := func(kind, name, key string, location *model.Location, attributes map[string]map[string]any, evidenceIDs ...string) string {
		id := nodeID(kind, key)
		if _, exists := result.Nodes[id]; exists {
			return id
		}
		if attributes == nil {
			attributes = map[string]map[string]any{}
		}
		if evidenceIDs == nil {
			evidenceIDs = []string{}
		}
		result.Nodes[id] = model.Node{
			ID: id, Kind: kind, Name: name, Language: "go", Location: location,
			Attributes: attributes, EvidenceIDs: unique(evidenceIDs),
		}
		return id
	}
	addNode := func(kind, name string, location *model.Location, attributes map[string]map[string]any, evidenceIDs ...string) string {
		return addNodeWithKey(kind, name, name, location, attributes, evidenceIDs...)
	}
	addEvidence := func(kind, extractor, file string, line, column int) string {
		location := (*model.Location)(nil)
		parts := []string{kind, extractor, file}
		if file != "" && line > 0 {
			location = &model.Location{Path: file, StartLine: line, StartColumn: column}
			parts = append(parts, fmt.Sprint(line), fmt.Sprint(column))
		}
		id, _ := model.StableID("evidence", parts...)
		if _, exists := result.Evidence[id]; !exists {
			result.Evidence[id] = model.Evidence{ID: id, Kind: kind, Extractor: extractor, Location: location}
		}
		return id
	}
	addEdge := func(kind, from, to, provenance, certainty, source string, evidenceIDs []string, attributes map[string]map[string]any) {
		if attributes == nil {
			attributes = map[string]map[string]any{}
		}
		id, _ := model.StableID("edge", kind, from, to, provenance, certainty, source)
		result.Edges = append(result.Edges, model.Edge{
			ID: id, Kind: kind, From: from, To: to, Provenance: provenance,
			Certainty: certainty, EvidenceIDs: unique(evidenceIDs), Attributes: attributes,
		})
	}
	addFact := func(kind, subject, provenance, certainty, source string, evidenceIDs []string, attributes map[string]map[string]any) {
		id, _ := model.StableID("fact", kind, subject, provenance, certainty, source)
		result.Facts = append(result.Facts, model.Fact{
			ID: id, Kind: kind, Subject: subject, Related: []string{}, Provenance: provenance,
			Certainty: certainty, EvidenceIDs: unique(evidenceIDs), Attributes: attributes,
		})
	}
	addRelatedFact := func(kind, subject, provenance, certainty, source string, related, evidenceIDs []string, attributes map[string]map[string]any) {
		id, _ := model.StableID("fact", kind, subject, provenance, certainty, source)
		result.Facts = append(result.Facts, model.Fact{
			ID: id, Kind: kind, Subject: subject, Related: unique(related), Provenance: provenance,
			Certainty: certainty, EvidenceIDs: unique(evidenceIDs), Attributes: attributes,
		})
	}

	for _, pkg := range repository.Packages {
		packageIDs[pkg.ImportPath] = addNode("package", pkg.ImportPath, nil, map[string]map[string]any{
			"go": {"dir": pkg.Dir, "import_path": pkg.ImportPath},
		})
	}
	for _, pkg := range analysis.Packages {
		if packageIDs[pkg.ImportPath] == "" {
			packageIDs[pkg.ImportPath] = addNode("package", pkg.ImportPath, nil, map[string]map[string]any{
				"go": {"import_path": pkg.ImportPath},
			})
		}
	}
	for _, file := range repository.Files {
		fileIDs[file.Path] = addNode("file", file.Path, &model.Location{Path: file.Path, StartLine: 1}, map[string]map[string]any{
			"go": {"package": file.Package, "test": file.Test},
		})
		if packageID := packageIDs[file.Package]; packageID != "" {
			addEdge("contains", packageID, fileIDs[file.Path], "extracted", "exact", "file:"+file.Path, nil, nil)
		}
	}
	for _, pkg := range analysis.Packages {
		packageID := packageIDs[pkg.ImportPath]
		for _, declaration := range pkg.Declarations {
			kind := declarationKind(declaration.Kind)
			location := &model.Location{Path: declaration.File, StartLine: declaration.Line}
			evidenceID := addEvidence("source.declaration", "go.analyzer", declaration.File, declaration.Line, 0)
			attributes := map[string]map[string]any{"go": {"declaration_id": declaration.ID, "type": declaration.Type}}
			node := addNodeWithKey(kind, declaration.Name, pkg.ImportPath+":"+declaration.ID, location, attributes, evidenceID)
			symbolIDs[declaration.ID] = node
			addEdge("contains", packageID, node, "extracted", "exact", declaration.ID, []string{evidenceID}, nil)
		}
	}

	for _, dependency := range analysis.Dependencies {
		from := packageIDs[dependency.From]
		if from == "" {
			continue
		}
		to := packageIDs[dependency.To]
		if to == "" {
			to = addNode("package", dependency.To, nil, map[string]map[string]any{
				"go": {"import_path": dependency.To, "external": true},
			})
			packageIDs[dependency.To] = to
		}
		certainty := "exact"
		if dependency.Resolution == "unresolved" {
			certainty = "unknown"
		}
		var evidenceIDs []string
		hops := make([]any, 0, len(dependency.Hops))
		for _, hop := range dependency.Hops {
			evidenceIDs = append(evidenceIDs, addEvidence("source.import", "go.analyzer", hop.File, hop.Line, 0))
			hops = append(hops, map[string]any{"from": hop.From, "to": hop.To, "file": hop.File, "line": hop.Line})
		}
		if len(evidenceIDs) == 0 {
			evidenceIDs = append(evidenceIDs, addEvidence("source.import", "go.analyzer", dependency.File, dependency.Line, 0))
		}
		addEdge("depends_on", from, to, "extracted", certainty,
			fmt.Sprintf("%t:%s:%s:%d:%s", dependency.Direct, strings.Join(dependency.Path, "\x00"), dependency.File, dependency.Line, dependency.To), evidenceIDs,
			map[string]map[string]any{"go": {"direct": dependency.Direct, "path": dependency.Path, "resolution": dependency.Resolution, "hops": hops}})
	}

	for _, call := range calls.Calls {
		caller := symbolIDs[call.Caller]
		if caller == "" {
			caller = addNode("function", call.Caller, nil, map[string]map[string]any{"go": {"synthetic": true}})
			symbolIDs[call.Caller] = caller
		}
		evidenceID := addEvidence("source.call", "go.callgraph", call.File, call.Line, call.Column)
		if call.Resolution == "unknown" || call.Target == "" {
			addFact("call.unresolved", caller, "extracted", "unknown",
				fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Kind), []string{evidenceID},
				map[string]map[string]any{"go": {"call_kind": call.Kind}})
			continue
		}
		target := symbolIDs[call.Target]
		if target == "" {
			target = addNode("function", call.Target, nil, map[string]map[string]any{"go": {"external": call.Resolution == "external"}})
			symbolIDs[call.Target] = target
		}
		certainty := "exact"
		if call.Resolution == "possible" {
			certainty = "possible"
		}
		callAttributes := map[string]any{"call_kind": call.Kind, "resolution": call.Resolution}
		if call.Interface != "" {
			callAttributes["interface"] = call.Interface
		}
		if call.SSAOperationID != "" {
			callAttributes["ssa_operation_id"] = call.SSAOperationID
		}
		addEdge("calls", caller, target, "extracted", certainty,
			fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Kind), []string{evidenceID},
			map[string]map[string]any{"go": callAttributes})
	}

	semanticOperations := gosemantic.Extract(calls.Calls)
	var handleOperationNodes []handleOperationNode
	type outboundRequest struct {
		node, source, method, path, resolution, evidenceID string
	}
	var outboundRequests []outboundRequest
	for _, operation := range semanticOperations {
		caller := symbolIDs[operation.Caller]
		if caller == "" {
			continue
		}
		target := symbolIDs[operation.Target]
		source := fmt.Sprintf("%s:%d:%d:%s", operation.File, operation.Line, operation.Column, operation.Target)
		evidenceID := addEvidence("source.operation", "go.semantic", operation.File, operation.Line, operation.Column)
		location := (*model.Location)(nil)
		if operation.File != "" && operation.Line > 0 {
			location = &model.Location{Path: operation.File, StartLine: operation.Line, StartColumn: operation.Column}
		}
		codepolicyAttributes := map[string]any{"operation": operation.Kind, "package": operation.Package, "symbol": operation.Symbol, "target": operation.Target}
		if operation.SSAOperationID != "" {
			codepolicyAttributes["ssa_operation_id"] = operation.SSAOperationID
		}
		if strings.HasPrefix(operation.Kind, "network.") {
			codepolicyAttributes["destination_resolution"] = operation.DestinationResolution
			if operation.Destination != "" {
				codepolicyAttributes["destination"] = operation.Destination
			}
			if operation.Kind == "network.request" {
				codepolicyAttributes["request_resolution"] = operation.RequestResolution
				if operation.RequestMethod != "" {
					codepolicyAttributes["request_method"] = operation.RequestMethod
				}
				if operation.RequestPath != "" {
					codepolicyAttributes["request_path"] = operation.RequestPath
				}
			}
		}
		if operation.Kind == "reliability.timeout" {
			codepolicyAttributes["duration_resolution"] = operation.DurationResolution
			if operation.DurationResolution == "exact" {
				codepolicyAttributes["duration_ns"] = operation.DurationNanos
			}
		}
		if strings.HasPrefix(operation.Kind, "lock.") {
			codepolicyAttributes["lock_mode"] = operation.LockMode
		}
		operationNode := addNodeWithKey("operation", operation.Kind, operation.Kind+":"+source, location, map[string]map[string]any{
			"codepolicy": codepolicyAttributes,
			"go":         {"resolution": operation.Resolution, "caller": operation.Caller, "call_kind": operation.CallKind},
		}, evidenceID)
		if isHandleOperationKind(operation.Kind) {
			handleOperationNodes = append(handleOperationNodes, handleOperationNode{kind: operation.Kind, ssaID: operation.SSAOperationID, node: operationNode, mode: operation.LockMode, callKind: operation.CallKind})
		}
		addEdge("contains", caller, operationNode, "extracted", "exact", "operation:"+operation.Kind+":"+source, []string{evidenceID}, nil)
		var related []string
		if target != "" {
			related = append(related, target)
			addEdge("references", operationNode, target, "extracted", "exact", "operation-target:"+operation.Kind+":"+source, []string{evidenceID}, nil)
		}
		addRelatedFact(operation.Kind, operationNode, "extracted", "exact", source, related, []string{evidenceID}, map[string]map[string]any{
			"codepolicy": codepolicyAttributes,
		})
		if operation.Kind == "network.request" {
			outboundRequests = append(outboundRequests, outboundRequest{
				node: operationNode, source: source, method: operation.RequestMethod, path: operation.RequestPath,
				resolution: operation.RequestResolution, evidenceID: evidenceID,
			})
		}
	}

	apiRouteUnresolved := 0
	type apiRouteContract struct {
		node, method, path, resolution string
		evidenceID                     string
	}
	var apiRoutes []apiRouteContract
	for _, call := range calls.Calls {
		if call.RouteResolution == "" {
			continue
		}
		caller := symbolIDs[call.Caller]
		if caller == "" {
			apiRouteUnresolved++
			continue
		}
		source := fmt.Sprintf("%s:%d:%d:%s:%s", call.File, call.Line, call.Column, call.Target, call.RoutePath)
		evidenceID := addEvidence("source.api_route", "go.net_http", call.File, call.Line, call.Column)
		location := (*model.Location)(nil)
		if call.File != "" && call.Line > 0 {
			location = &model.Location{Path: call.File, StartLine: call.Line, StartColumn: call.Column}
		}
		attributes := map[string]any{
			"resolution":         call.RouteResolution,
			"handler_resolution": call.RouteHandlerResolution,
			"target":             call.Target,
		}
		if call.RouteMethod != "" {
			attributes["method"] = call.RouteMethod
		}
		if call.RoutePath != "" {
			attributes["path"] = call.RoutePath
		}
		if call.RouteHandler != "" {
			attributes["handler"] = call.RouteHandler
		}
		routeNode := addNodeWithKey("operation", "api.route", source, location, map[string]map[string]any{
			"codepolicy": attributes,
			"go":         {"caller": call.Caller, "resolution": call.Resolution},
		}, evidenceID)
		addEdge("contains", caller, routeNode, "extracted", call.RouteResolution, "route:"+source, []string{evidenceID}, nil)
		related := []string{}
		if handlerNode := symbolIDs[call.RouteHandler]; handlerNode != "" {
			related = append(related, handlerNode)
			addEdge("references", routeNode, handlerNode, "extracted", call.RouteHandlerResolution, "route-handler:"+source, []string{evidenceID}, nil)
		}
		addRelatedFact("api.route", routeNode, "extracted", call.RouteResolution, source, related, []string{evidenceID}, map[string]map[string]any{
			"codepolicy": attributes,
		})
		apiRoutes = append(apiRoutes, apiRouteContract{node: routeNode, method: call.RouteMethod, path: call.RoutePath, resolution: call.RouteResolution, evidenceID: evidenceID})
		if call.RouteResolution != "exact" || call.RouteHandlerResolution != "exact" {
			apiRouteUnresolved++
		}
	}
	com…6804 tokens truncated…
			acquireSitesByID[call.SSAOperationID] = call
		}
		if call.Target == releaseFunction {
			releaseSitesByID[call.SSAOperationID] = call
		}
	}
	acquireSites := make([]goanalyzer.Call, 0, len(acquireSitesByID))
	for _, call := range acquireSitesByID {
		acquireSites = append(acquireSites, call)
	}
	releaseSites := make([]goanalyzer.Call, 0, len(releaseSitesByID))
	for _, call := range releaseSitesByID {
		releaseSites = append(releaseSites, call)
	}
	if len(acquireSites) != 1 || len(releaseSites) != 1 || acquireSites[0].Caller != releaseSites[0].Caller {
		return false
	}
	if !allFunctionPathsReachOperation(acquireFunction, acquisition.ssaID, controlFlow, calls) ||
		!allFunctionPathsReachOperation(releaseFunction, release.ssaID, controlFlow, calls) {
		return false
	}
	callerAcquisition := handleOperationNode{ssaID: acquireSites[0].SSAOperationID}
	callerRelease := handleOperationNode{ssaID: releaseSites[0].SSAOperationID, callKind: releaseSites[0].Kind}
	return callerAcquisition.ssaID != "" && callerRelease.ssaID != "" &&
		handleReleaseAcrossExpandedCalls(callerAcquisition, callerRelease, controlFlow, calls)
}

// handleReleaseAcrossExpandedCalls proves that every interprocedural CFG path
// from the acquisition helper call reaches the release helper call. The
// context-sensitive CFG replaces ordinary sequence edges at statically
// resolved in-repository calls with call.target/call.return edges.
func handleReleaseAcrossExpandedCalls(acquisition, release handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call) bool {
	if acquisition.ssaID == "" || release.ssaID == "" {
		return false
	}
	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, block := range controlFlow.Blocks {
		if strings.Contains(block.ID, "#ssa:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[acquisition.ssaID]; !ok {
		return false
	}
	if _, ok := blocks[release.ssaID]; !ok {
		return false
	}
	adjacency := map[string][]string{}
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK {
			continue
		}
		switch edge.Kind {
		case "sequence", "successor", "branch.true", "branch.false", "call.target", "call.return", "defer.target", "defer.return":
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	nonReturning := map[string]bool{}
	for _, call := range calls {
		if call.SSAOperationID == "" || !isNonReturningTarget(call.Target) {
			continue
		}
		for id := range blocks {
			if id == call.SSAOperationID || strings.HasPrefix(id, call.SSAOperationID+"#ctx:") {
				nonReturning[id] = true
			}
		}
	}
	state := map[string]uint8{}
	var reachesRelease func(string) bool
	reachesRelease = func(node string) bool {
		if node == release.ssaID {
			return true
		}
		switch state[node] {
		case 1, 3:
			return false
		case 2:
			return true
		}
		if nonReturning[node] {
			state[node] = 3
			return false
		}
		state[node] = 1
		block := blocks[node]
		if contains(block.Actions, "panic") {
			state[node] = 3
			return false
		}
		next := adjacency[node]
		if len(next) == 0 || (block.Return && len(next) == 0) {
			state[node] = 3
			return false
		}
		for _, successor := range next {
			if !reachesRelease(successor) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesRelease(acquisition.ssaID)
}

func allFunctionPathsReachOperation(functionID, terminalID string, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call) bool {
	entry := ""
	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, function := range controlFlow.Functions {
		if function.ID == functionID {
			entry = function.SSAEntryBlock
			break
		}
	}
	if entry == "" {
		return false
	}
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[entry]; !ok {
		return false
	}
	if _, ok := blocks[terminalID]; !ok {
		return false
	}
	exits := map[string]bool{}
	for _, call := range calls {
		if call.Caller == functionID && isNonReturningTarget(call.Target) && call.SSAOperationID != "" {
			exits[call.SSAOperationID] = true
		}
	}
	adjacency := map[string][]string{}
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK {
			continue
		}
		if edge.Kind == "sequence" || edge.Kind == "successor" || edge.Kind == "branch.true" || edge.Kind == "branch.false" {
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	state := map[string]uint8{}
	var reachesTerminal func(string) bool
	reachesTerminal = func(node string) bool {
		if node == terminalID {
			return true
		}
		if state[node] == 1 || state[node] == 3 || exits[node] {
			return false
		}
		if state[node] == 2 {
			return true
		}
		state[node] = 1
		block := blocks[node]
		if block.Return || contains(block.Actions, "panic") || len(adjacency[node]) == 0 {
			state[node] = 3
			return false
		}
		for _, next := range adjacency[node] {
			if !reachesTerminal(next) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesTerminal(entry)
}

func handleReleaseSitesOnAllReturns(acquisition handleOperationNode, releases []handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call, dataFlow goanalyzer.DataFlowGraph) bool {
	if acquisition.ssaID == "" || len(releases) == 0 {
		return false
	}
	functionID := strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0]
	if functionID == "" {
		return false
	}
	terminals := make(map[string]bool, len(releases))
	for _, release := range releases {
		if release.ssaID == "" || !strings.HasPrefix(release.ssaID, functionID+"#ssa:") {
			return false
		}
		terminals[release.ssaID] = true
	}
	processExitNodes := map[string]bool{}
	nonReturningNodes := map[string]bool{}
	for _, call := range calls {
		if call.Caller == functionID && call.SSAOperationID != "" {
			if isProcessExitTarget(call.Target) {
				processExitNodes[call.SSAOperationID] = true
			}
			if isNonReturningTarget(call.Target) {
				nonReturningNodes[call.SSAOperationID] = true
			}
		}
	}

	blocks := make(map[string]goanalyzer.ControlFlowBlock)
	adjacency := make(map[string][]string)
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[acquisition.ssaID]; !ok {
		return false
	}
	for terminal := range terminals {
		if _, ok := blocks[terminal]; !ok {
			return false
		}
	}
	unsafeEdges := errorFailureEdges(acquisition, controlFlow, dataFlow)
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK || unsafeEdges[edge.From+"\x00"+edge.To] {
			continue
		}
		if edge.Kind == "sequence" || edge.Kind == "successor" || edge.Kind == "branch.true" || edge.Kind == "branch.false" {
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	for _, release := range releases {
		if release.callKind == "defer" && canReachAny(release.ssaID, processExitNodes, adjacency) {
			return false
		}
	}

	state := make(map[string]uint8)
	var reachesRelease func(string) bool
	reachesRelease = func(node string) bool {
		if terminals[node] {
			return true
		}
		switch state[node] {
		case 1, 3: // A reachable cycle or a previously unsafe continuation.
			return false
		case 2:
			return true
		}
		if nonReturningNodes[node] {
			state[node] = 3
			return false
		}
		state[node] = 1
		block := blocks[node]
		if block.Return || contains(block.Actions, "panic") {
			state[node] = 3
			return false
		}
		next := adjacency[node]
		if len(next) == 0 {
			state[node] = 3
			return false
		}
		for _, successor := range next {
			if !reachesRelease(successor) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesRelease(acquisition.ssaID)
}

func canReachAny(start string, targets map[string]bool, adjacency map[string][]string) bool {
	seen := map[string]bool{}
	queue := []string{start}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if seen[current] {
			continue
		}
		seen[current] = true
		if targets[current] {
			return true
		}
		queue = append(queue, adjacency[current]...)
	}
	return false
}

func isProcessExitTarget(target string) bool {
	if target == "os.Exit" || target == "syscall.Exit" {
		return true
	}
	return strings.HasPrefix(target, "log.Fatal") || strings.HasPrefix(target, "log.(*Logger).Fatal")
}

func isNonReturningTarget(target string) bool {
	return isProcessExitTarget(target) || target == "runtime.Goexit"
}

// errorFailureEdges returns only the error-return branch guarded by an error
// value extracted from the specified operation result.
func errorFailureEdges(operation handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, dataFlow goanalyzer.DataFlowGraph) map[string]bool {
	unsafe := map[string]bool{}
	if operation.ssaID == "" {
		return unsafe
	}
	functionID := strings.SplitN(operation.ssaID, "#ssa:", 2)[0]
	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	errorValues := map[string]bool{}
	for _, definition := range dataFlow.Edges {
		if definition.From != operation.ssaID || definition.Kind != "value.definition" {
			continue
		}
		for _, extract := range dataFlow.Edges {
			if extract.From != definition.To || extract.Kind != "value.transform" {
				continue
			}
			for _, value := range dataFlow.Values {
				if value.ID == extract.To && strings.Contains(value.Type, "error") {
					errorValues[value.ID] = true
				}
			}
		}
	}
	for _, edge := range controlFlow.Edges {
		if edge.Condition != "error_nil" && edge.Condition != "error_non_nil" {
			continue
		}
		block, ok := blocks[edge.From]
		if !ok || block.Kind != "ssa.If" {
			continue
		}
		conditionValues := map[string]bool{}
		for _, use := range dataFlow.Edges {
			if use.To == edge.From && use.Kind == "value.use" {
				conditionValues[use.From] = true
			}
		}
		guardsError := false
		for _, transform := range dataFlow.Edges {
			if transform.Kind == "value.transform" && errorValues[transform.From] && conditionValues[transform.To] {
				guardsError = true
			}
		}
		isFailureBranch := edge.Condition == "error_non_nil" && edge.Kind == "branch.true" ||
			edge.Condition == "error_nil" && edge.Kind == "branch.false"
		if guardsError && isFailureBranch {
			unsafe[edge.From+"\x00"+edge.To] = true
		}
	}
	return unsafe
}

func countUnprovenResourceOperations(operations []handleOperationNode, proven map[string]bool) int {
	count := 0
	for _, operation := range operations {
		if operation.kind != "resource.acquire" && operation.kind != "resource.release" && operation.kind != "lock.acquire" && operation.kind != "lock.release" {
			continue
		}
		if !proven[operation.node] {
			count++
		}
	}
	return count
}

func transactionOutcomeAttemptedOnAllSuccessPaths(acquisition handleOperationNode, outcomes []handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, dataFlow goanalyzer.DataFlowGraph, calls []goanalyzer.Call) bool {
	if acquisition.ssaID == "" || len(outcomes) == 0 {
		return false
	}
	functionID := strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0]
	if functionID == "" {
		return false
	}
	terminals := map[string]bool{}
	for _, outcome := range outcomes {
		if outcome.ssaID == "" || !strings.HasPrefix(outcome.ssaID, functionID+"#ssa:") {
			return false
		}
		terminals[outcome.ssaID] = true
	}

	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[acquisition.ssaID]; !ok {
		return false
	}
	for terminal := range terminals {
		if _, ok := blocks[terminal]; !ok {
			return false
		}
	}

	// Exclude only the error-return branch whose tested error value is derived
	// from this Begin result. That branch has no transaction to finalize.
	unsafeEdges := errorFailureEdges(acquisition, controlFlow, dataFlow)

	adjacency := map[string][]string{}
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK || unsafeEdges[edge.From+"\x00"+edge.To] {
			continue
		}
		if edge.Kind == "sequence" || edge.Kind == "successor" || edge.Kind == "branch.true" || edge.Kind == "branch.false" {
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	processExitNodes := map[string]bool{}
	nonReturningNodes := map[string]bool{}
	for _, call := range calls {
		if call.Caller == functionID && call.SSAOperationID != "" {
			if isProcessExitTarget(call.Target) {
				processExitNodes[call.SSAOperationID] = true
			}
			if isNonReturningTarget(call.Target) {
				nonReturningNodes[call.SSAOperationID] = true
			}
		}
	}
	for _, outcome := range outcomes {
		if outcome.callKind == "defer" && canReachAny(outcome.ssaID, processExitNodes, adjacency) {
			return false
		}
	}
	state := map[string]uint8{}
	var reachesOutcome func(string) bool
	reachesOutcome = func(node string) bool {
		if terminals[node] {
			return true
		}
		if state[node] == 1 || state[node] == 3 {
			return false
		}
		if state[node] == 2 {
			return true
		}
		if nonReturningNodes[node] {
			state[node] = 3
			return false
		}
		state[node] = 1
		block := blocks[node]
		if block.Return || contains(block.Actions, "panic") {
			state[node] = 3
			return false
		}
		next := adjacency[node]
		if len(next) == 0 {
			state[node] = 3
			return false
		}
		for _, successor := range next {
			if !reachesOutcome(successor) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesOutcome(acquisition.ssaID)
}

func isTupleValueType(typeName string) bool {
	return strings.HasPrefix(typeName, "(") && strings.HasSuffix(typeName, ")") && strings.Contains(typeName, ",")
}

func semanticCallSiteKey(file string, line, column int, caller, target string) string {
	return fmt.Sprintf("%s:%d:%d:%s:%s", file, line, column, caller, target)
}

func unique(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	values = append([]string(nil), values...)
	sort.Strings(values)
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
