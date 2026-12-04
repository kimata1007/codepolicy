package golang

import (
	"fmt"
	"go/ast"
	"sort"
	"strings"

	"golang.org/x/tools/go/cfg"
)

// ControlFlowGraph contains deterministic per-function CFG blocks and edges.
// Call sites remain linked to the interprocedural call graph through Calls.
type ControlFlowGraph struct {
	Functions   []ControlFlowFunction
	Blocks      []ControlFlowBlock
	Edges       []ControlFlowEdge
	Calls       []Call
	CallSites   []ControlFlowCallSite
	Diagnostics []Diagnostic
	Coverage    string
}

type ControlFlowCallSite struct {
	Call    Call
	BlockID string
}

type ControlFlowFunction struct {
	ID            string
	Name          string
	File          string
	Line          int
	EntryBlock    string
	ExitBlocks    []string
	SSAEntryBlock string
	SSAExitBlocks []string
}

type ControlFlowBlock struct {
	ID          string
	Function    string
	CallContext string
	Index       int
	Kind        string
	File        string
	Line        int
	Return      bool
	Actions     []string
}

type ControlFlowEdge struct {
	From      string
	To        string
	Kind      string
	Condition string
}

// BuildControlFlow builds a CFG for each Go function and function literal.
// It preserves branch, loop, defer, return, and call-site structure without
// claiming to model panic recovery or condition truth values.
func BuildControlFlow(analysis Analysis, calls CallGraph) ControlFlowGraph {
	result := ControlFlowGraph{Coverage: "complete", Calls: append([]Call(nil), calls.Calls...)}
	callBlocks := make(map[string]map[string]bool)
	if analysis.Coverage.Syntax != "complete" || calls.Coverage != "complete" {
		result.Coverage = "partial"
	}
	for _, pkg := range analysis.Packages {
		if pkg.fileSet == nil {
			result.Coverage = "partial"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_missing_fileset", Message: "control-flow analysis requires source position information"})
			continue
		}
		for _, file := range pkg.astFiles {
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil {
					continue
				}
				position := pkg.fileSet.Position(function.Pos())
				fileName := relativePathFromPackage(pkg, position.Filename)
				id := functionDeclarationID(pkg, function, fileName, position.Line)
				if id == "" {
					id = fmt.Sprintf("%s:%d:%s", fileName, position.Line, function.Name.Name)
				}
				appendFunctionCFG(&result, pkg, id, function.Name.Name, function.Body, callBlocks)
				ast.Inspect(function.Body, func(node ast.Node) bool {
					literal, ok := node.(*ast.FuncLit)
					if !ok {
						return true
					}
					literalPos := pkg.fileSet.Position(literal.Pos())
					literalID := fmt.Sprintf("%s#literal:%d:%d", fileName, literalPos.Line, literalPos.Column)
					appendFunctionCFG(&result, pkg, literalID, "<function literal>", literal.Body, callBlocks)
					return true
				})
			}
		}
	}
	for _, call := range calls.Calls {
		key := callBlockKey(call.Caller, call.File, call.Line)
		blocks := callBlocks[key]
		if len(blocks) == 0 {
			result.Coverage = "partial"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_callsite_unmapped", Path: call.File, Message: "a call-graph site could not be associated with a control-flow block"})
			continue
		}
		blockIDs := make([]string, 0, len(blocks))
		for blockID := range blocks {
			blockIDs = append(blockIDs, blockID)
		}
		sort.Strings(blockIDs)
		for _, blockID := range blockIDs {
			result.CallSites = append(result.CallSites, ControlFlowCallSite{Call: call, BlockID: blockID})
		}
	}
	appendSSAControlFlow(&result, calls)
	sort.Slice(result.Functions, func(i, j int) bool { return result.Functions[i].ID < result.Functions[j].ID })
	sort.Slice(result.Blocks, func(i, j int) bool { return result.Blocks[i].ID < result.Blocks[j].ID })
	sort.Slice(result.Edges, func(i, j int) bool {
		if result.Edges[i].From != result.Edges[j].From {
			return result.Edges[i].From < result.Edges[j].From
		}
		if result.Edges[i].To != result.Edges[j].To {
			return result.Edges[i].To < result.Edges[j].To
		}
		if result.Edges[i].Kind != result.Edges[j].Kind {
			return result.Edges[i].Kind < result.Edges[j].Kind
		}
		return result.Edges[i].Condition < result.Edges[j].Condition
	})
	result.Edges = uniqueControlFlowEdges(result.Edges)
	sort.Slice(result.Diagnostics, func(i, j int) bool {
		if result.Diagnostics[i].Path != result.Diagnostics[j].Path {
			return result.Diagnostics[i].Path < result.Diagnostics[j].Path
		}
		return result.Diagnostics[i].Code < result.Diagnostics[j].Code
	})
	return result
}

func uniqueControlFlowEdges(edges []ControlFlowEdge) []ControlFlowEdge {
	if len(edges) < 2 {
		return edges
	}
	result := edges[:1]
	for _, edge := range edges[1:] {
		previous := result[len(result)-1]
		if edge.From == previous.From && edge.To == previous.To && edge.Kind == previous.Kind && edge.Condition == previous.Condition {
			continue
		}
		result = append(result, edge)
	}
	return result
}

func appendSSAControlFlow(result *ControlFlowGraph, calls CallGraph) {
	if len(calls.ssaFunctions) == 0 && len(calls.Calls) > 0 {
		result.Coverage = "partial"
		result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_ssa_missing", Message: "interprocedural control flow requires SSA function blocks"})
		return
	}
	type ssaBlockRef struct {
		first string
		last  string
	}
	entries := make(map[string]string, len(calls.ssaFunctions))
	returns := make(map[string][]string, len(calls.ssaFunctions))
	blockRefs := make(map[string]map[int]ssaBlockRef, len(calls.ssaFunctions))
	callNodes := make(map[string]string)
	callNodesByLine := make(map[string][]string)
	callNodeTargets := make(map[string]string)
	continuations := make(map[string][]string)
	deferRuns := make(map[string][]string)
	deferRunContinuations := make(map[string][]string)
	for _, function := range calls.ssaFunctions {
		blockRefs[function.ID] = make(map[int]ssaBlockRef, len(function.Blocks))
		for _, block := range function.Blocks {
			instructions := block.Instructions
			if len(instructions) == 0 {
				instructions = []ssaInstructionFlow{{BlockIndex: block.Index, Index: -1, Kind: "Empty"}}
			}
			ref := ssaBlockRef{}
			for _, instruction := range instructions {
				id := fmt.Sprintf("%s#ssa:%d:%d", function.ID, block.Index, instruction.Index)
				if ref.first == "" {
					ref.first = id
				}
				ref.last = id
				file := instruction.File
				line := instruction.Line
				if file == "" {
					file = functionFile(calls.ssaFunctions, function.ID)
				}
				actions := ssaInstructionActions(instruction.Kind)
				result.Blocks = append(result.Blocks, ControlFlowBlock{
					ID: id, Function: function.ID, Index: block.Index, Kind: "ssa." + instruction.Kind,
					File: file, Line: line, Return: instruction.Kind == "Return", Actions: actions,
				})
				if instruction.Kind == "Return" {
					returns[function.ID] = append(returns[function.ID], id)
				}
				if instruction.Kind == "Call" || instruction.Kind == "Go" || instruction.Kind == "Defer" {
					key := callInstructionKey(function.ID, instruction.File, instruction.Line, instruction.Column)
					callNodes[key] = id
					lineKey := callLineKey(function.ID, instruction.File, instruction.Line)
					callNodesByLine[lineKey] = append(callNodesByLine[lineKey], id)
					callNodeTargets[id] = instruction.Target
				}
				if instruction.Kind == "RunDefers" {
					deferRuns[function.ID] = append(deferRuns[function.ID], id)
				}
			}
			blockRefs[function.ID][block.Index] = ref
			if entries[function.ID] == "" {
				entries[function.ID] = ref.first
			}
			for index := 0; index+1 < len(instructions); index++ {
				from := fmt.Sprintf("%s#ssa:%d:%d", function.ID, block.Index, instructions[index].Index)
				to := fmt.Sprintf("%s#ssa:%d:%d", function.ID, block.Index, instructions[index+1].Index)
				result.Edges = append(result.Edges, ControlFlowEdge{From: from, To: to, Kind: "sequence"})
				if instructions[index].Kind == "Call" {
					key := callInstructionKey(function.ID, instructions[index].File, instructions[index].Line, instructions[index].Column)
					continuations[key] = append(continuations[key], to)
				}
				if instructions[index].Kind == "RunDefers" {
					deferRunContinuations[from] = append(deferRunContinuations[from], to)
				}
			}
		}
		for _, block := range function.Blocks {
			ref := blockRefs[function.ID][block.Index]
			if len(block.Instructions) > 0 && block.Instructions[len(block.Instructions)-1].Kind == "Call" {
				last := block.Instructions[len(block.Instructions)-1]
				key := callInstructionKey(function.ID, last.File, last.Line, last.Column)
				for _, successor := range block.Successors {
					if to := blockRefs[function.ID][successor].first; to != "" {
						continuations[key] = append(continuations[key], to)
					}
				}
			}
			if len(block.Instructions) > 0 && block.Instructions[len(block.Instructions)-1].Kind == "RunDefers" {
				runID := fmt.Sprintf("%s#ssa:%d:%d", function.ID, block.Index, block.Instructions[len(block.Instructions)-1].Index)
				for _, successor := range block.Successors {
					if to := blockRefs[function.ID][successor].first; to != "" {
						deferRunContinuations[runID] = append(deferRunContinuations[runID], to)
					}
				}
			}
			for successorIndex, successor := range block.Successors {
				to := blockRefs[function.ID][successor].first
				kind := "successor"
				if block.Branch && len(block.Successors) == 2 {
					if successorIndex == 0 {
						kind = "branch.true"
					} else {
						kind = "branch.false"
					}
				}
				if ref.last != "" && to != "" {
					result.Edges = append(result.Edges, ControlFlowEdge{From: ref.last, To: to, Kind: kind, Condition: block.Condition})
				}
			}
		}
	}
	for i := range result.Functions {
		function := &result.Functions[i]
		function.SSAEntryBlock = entries[function.ID]
		function.SSAExitBlocks = append([]string(nil), returns[function.ID]...)
		sort.Strings(function.SSAExitBlocks)
	}
	ssaBlocksByFunction := make(map[string][]ControlFlowBlock)
	ssaBlockByID := make(map[string]ControlFlowBlock)
	for _, block := range result.Blocks {
		if !strings.Contains(block.ID, "#ssa:") {
			continue
		}
		ssaBlocksByFunction[block.Function] = append(ssaBlocksByFunction[block.Function], block)
		ssaBlockByID[block.ID] = block
	}
	baseSSAEdges := make([]ControlFlowEdge, 0, len(result.Edges))
	for _, edge := range result.Edges {
		from, fromOK := ssaBlockByID[edge.From]
		to, toOK := ssaBlockByID[edge.To]
		if fromOK && toOK && from.Function == to.Function {
			baseSSAEdges = append(baseSSAEdges, edge)
		}
	}
	hasInRepositoryCalls := make(map[string]bool)
	for _, call := range calls.Calls {
		if call.Resolution == "exact" && call.Target != "" {
			hasInRepositoryCalls[call.Caller] = true
		}
	}
	callCounts := make(map[string]map[string]bool)
	deferredTargets := make(map[string][]string)
	for _, call := range calls.Calls {
		key := callInstructionKey(call.Caller, call.File, call.Line, call.Column)
		callNode := callNodes[key]
		if callNode == "" && call.Resolution == "exact" {
			for _, candidate := range callNodesByLine[callLineKey(call.Caller, call.File, call.Line)] {
				if callNodeTargets[candidate] == call.Target {
					callNode = candidate
					break
				}
			}
		}
		if callNode == "" {
			if call.Kind == "defer" {
				result.Coverage = "partial"
				result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_defer_target_unmapped", Path: call.File, Message: "a deferred call could not be associated with an SSA instruction"})
			}
			if call.Resolution == "exact" && call.Kind == "direct" && entries[call.Target] != "" {
				result.Coverage = "partial"
				result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_ssa_callsite_unmapped", Path: call.File, Message: "an in-repository call could not be associated with an SSA instruction"})
			}
			continue
		}
		if call.Kind == "defer" {
			if call.Resolution != "exact" || entries[call.Target] == "" {
				result.Coverage = "partial"
				result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_defer_target_unresolved", Path: call.File, Message: "a deferred call target is not an exactly resolved in-repository function"})
				continue
			}
			deferredTargets[call.Caller] = append(deferredTargets[call.Caller], entries[call.Target])
			continue
		}
		if call.Kind == "go" {
			result.Coverage = "partial"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_goroutine_interleaving_unmodeled", Path: call.File, Message: "goroutine scheduling and interleavings are not modeled"})
			if entries[call.Target] != "" && call.Resolution == "exact" {
				result.Edges = append(result.Edges, ControlFlowEdge{From: callNode, To: entries[call.Target], Kind: "go.spawn"})
			}
			continue
		}
		calleeEntry := entries[call.Target]
		if call.Resolution != "exact" || calleeEntry == "" {
			continue
		}
		calleeExits := returns[call.Target]
		contextSpecific := !hasInRepositoryCalls[call.Target]
		if contextSpecific {
			calleeEntry, calleeExits = cloneSSAFunctionForCallsite(
				result, call.Target, callNode, entries[call.Target], returns[call.Target],
				ssaBlocksByFunction[call.Target], baseSSAEdges,
			)
		}
		if !contextSpecific {
			if callCounts[call.Target] == nil {
				callCounts[call.Target] = map[string]bool{}
			}
			callCounts[call.Target][callNode] = true
		}
		result.Edges = removeControlFlowEdge(result.Edges, callNode, "sequence")
		result.Edges = append(result.Edges, ControlFlowEdge{From: callNode, To: calleeEntry, Kind: "call.target"})
		for _, exit := range calleeExits {
			for _, next := range continuations[key] {
				result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: next, Kind: "call.return"})
			}
		}
	}
	for caller, deferredEntries := range deferredTargets {
		if len(deferRuns[caller]) == 0 {
			result.Coverage = "partial"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_defer_run_unmapped", Message: "deferred calls have no mapped RunDefers instruction"})
			continue
		}
		for _, runID := range deferRuns[caller] {
			result.Edges = removeControlFlowOutgoingEdges(result.Edges, runID)
			for _, entry := range deferredEntries {
				result.Edges = append(result.Edges, ControlFlowEdge{From: runID, To: entry, Kind: "defer.target"})
			}
			for _, targetFunction := range calls.ssaFunctions {
				for _, exit := range returns[targetFunction.ID] {
					if !containsString(deferredEntries, entries[targetFunction.ID]) {
						continue
					}
					for _, next := range deferRunContinuations[runID] {
						result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: next, Kind: "defer.return"})
					}
					for _, entry := range deferredEntries {
						if entry != entries[targetFunction.ID] {
							result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: entry, Kind: "defer.return"})
						}
					}
				}
			}
			result.Coverage = "partial"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_defer_execution_approximate", Message: "deferred targets are connected at RunDefers without tracking conditional registration or LIFO stack state"})
		}
	}
	for _, sites := range callCounts {
		if len(sites) > 1 {
			result.Coverage = "partial"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_context_insensitive_returns", Message: "returns from a shared callee are conservatively connected to all caller continuations"})
		}
	}
}

func cloneSSAFunctionForCallsite(
	result *ControlFlowGraph,
	functionID, callSiteID, entry string,
	exits []string,
	blocks []ControlFlowBlock,
	baseEdges []ControlFlowEdge,
) (string, []string) {
	if len(blocks) == 0 || callSiteID == "" {
		result.Coverage = "partial"
		result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_call_context_unavailable", Message: "an exact call target could not be cloned for call-site-specific return flow"})
		return entry, exits
	}
	context := callSiteID
	clones := make(map[string]string, len(blocks))
	for _, block := range blocks {
		clone := block
		clone.ID = block.ID + "#ctx:" + context
		clone.CallContext = context
		clones[block.ID] = clone.ID
		result.Blocks = append(result.Blocks, clone)
	}
	for _, edge := range baseEdges {
		from, fromOK := clones[edge.From]
		to, toOK := clones[edge.To]
		if fromOK && toOK {
			clone := edge
			clone.From, clone.To = from, to
			result.Edges = append(result.Edges, clone)
		}
	}
	clonedExits := make([]string, 0, len(exits))
	for _, exit := range exits {
		if clone := clones[exit]; clone != "" {
			clonedExits = append(clonedExits, clone)
		}
	}
	if clonedEntry := clones[entry]; clonedEntry != "" {
		return clonedEntry, clonedExits
	}
	result.Coverage = "partial"
	result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_call_context_entry_missing", Message: "a cloned callee has no mapped SSA entry block"})
	return entry, exits
}

func functionFile(functions []ssaFunctionFlow, id string) string {
	for _, function := range functions {
		if function.ID != id {
			continue
		}
		for _, block := range function.Blocks {
			for _, instruction := range block.Instructions {
				if instruction.File != "" {
					return instruction.File
				}
			}
		}
	}
	return ""
}

func ssaInstructionActions(kind string) []string {
	switch kind {
	case "Call":
		return []string{"call"}
	case "Go":
		return []string{"go"}
	case "Defer":
		return []string{"defer"}
	case "RunDefers":
		return []string{"defer.run"}
	case "Return":
		return []string{"return"}
	case "Panic":
		return []string{"panic"}
	case "If":
		return []string{"branch"}
	case "Store":
		return []string{"store"}
	default:
		return []string{}
	}
}

func callInstructionKey(caller, file string, line, column int) string {
	return fmt.Sprintf("%s\x00%s\x00%d\x00%d", caller, file, line, column)
}

func callLineKey(caller, file string, line int) string {
	return fmt.Sprintf("%s\x00%s\x00%d", caller, file, line)
}

func removeControlFlowEdge(edges []ControlFlowEdge, from, kind string) []ControlFlowEdge {
	filtered := edges[:0]
	for _, edge := range edges {
		if edge.From == from && edge.Kind == kind {
			continue
		}
		filtered = append(filtered, edge)
	}
	return filtered
}

func removeControlFlowOutgoingEdges(edges []ControlFlowEdge, from string) []ControlFlowEdge {
	filtered := edges[:0]
	for _, edge := range edges {
		if edge.From == from {
			continue
		}
		filtered = append(filtered, edge)
	}
	return filtered
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func appendFunctionCFG(result *ControlFlowGraph, pkg Package, id, name string, body *ast.BlockStmt, callBlocks map[string]map[string]bool) {
	if body == nil {
		return
	}
	mayReturn := func(*ast.CallExpr) bool { return true }
	graph := cfg.New(body, mayReturn)
	if len(graph.Blocks) == 0 {
		result.Coverage = "partial"
		result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "control_flow_empty", Message: "control-flow graph contains no entry block"})
		return
	}
	fset := pkg.fileSet
	position := fset.Position(body.Pos())
	file := relativePathFromPackage(pkg, position.Filename)
	function := ControlFlowFunction{ID: id, Name: name, File: file, Line: position.Line}
	blockIDs := make(map[*cfg.Block]string, len(graph.Blocks))
	for _, block := range graph.Blocks {
		blockIDs[block] = fmt.Sprintf("%s#block:%d", id, block.Index)
	}
	function.EntryBlock = blockIDs[graph.Blocks[0]]
	for _, block := range graph.Blocks {
		blockPosition := position
		if block.Stmt != nil {
			blockPosition = fset.Position(block.Stmt.Pos())
		} else if len(block.Nodes) != 0 {
			blockPosition = fset.Position(block.Nodes[0].Pos())
		}
		blockFile := relativePathFromPackage(pkg, blockPosition.Filename)
		if blockFile == "" {
			blockFile = file
		}
		actions := blockActions(block.Nodes)
		item := ControlFlowBlock{
			ID: blockIDs[block], Function: id, Index: int(block.Index), Kind: block.Kind.String(),
			File: blockFile, Line: blockPosition.Line, Return: containsAction(actions, "return"), Actions: actions,
		}
		result.Blocks = append(result.Blocks, item)
		for _, node := range block.Nodes {
			ast.Inspect(node, func(node ast.Node) bool {
				if _, nested := node.(*ast.FuncLit); nested {
					return false
				}
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				callPosition := fset.Position(call.Lparen)
				callFile := relativePathFromPackage(pkg, callPosition.Filename)
				key := callBlockKey(id, callFile, callPosition.Line)
				if callBlocks[key] == nil {
					callBlocks[key] = map[string]bool{}
				}
				callBlocks[key][item.ID] = true
				return true
			})
		}
		if len(block.Succs) == 0 {
			function.ExitBlocks = append(function.ExitBlocks, item.ID)
		}
		for _, successor := range block.Succs {
			result.Edges = append(result.Edges, ControlFlowEdge{
				From: blockIDs[block], To: blockIDs[successor], Kind: controlFlowEdgeKind(successor.Kind),
			})
		}
	}
	sort.Strings(function.ExitBlocks)
	result.Functions = append(result.Functions, function)
}

func callBlockKey(caller, file string, line int) string {
	return fmt.Sprintf("%s\x00%s\x00%d", caller, file, line)
}

func functionDeclarationID(pkg Package, function *ast.FuncDecl, file string, line int) string {
	for _, declaration := range pkg.Declarations {
		if declaration.File == file && declaration.Line == line && declaration.Name == function.Name.Name {
			return declaration.ID
		}
	}
	return ""
}

func blockActions(nodes []ast.Node) []string {
	actions := map[string]bool{}
	for _, node := range nodes {
		switch node.(type) {
		case *ast.ReturnStmt:
			actions["return"] = true
		case *ast.DeferStmt:
			actions["defer"] = true
		case *ast.GoStmt:
			actions["go"] = true
		case *ast.CallExpr:
			actions["call"] = true
		case *ast.BranchStmt:
			actions["branch"] = true
		}
	}
	result := make([]string, 0, len(actions))
	for action := range actions {
		result = append(result, action)
	}
	sort.Strings(result)
	return result
}

func controlFlowEdgeKind(kind cfg.BlockKind) string {
	switch kind {
	case cfg.KindIfThen:
		return "branch.true"
	case cfg.KindIfElse:
		return "branch.false"
	case cfg.KindIfDone:
		return "branch.join"
	case cfg.KindForBody, cfg.KindRangeBody:
		return "loop.body"
	case cfg.KindForLoop:
		return "loop.header"
	case cfg.KindForPost:
		return "loop.post"
	case cfg.KindForDone, cfg.KindRangeDone:
		return "loop.exit"
	default:
		return "successor"
	}
}

func containsAction(actions []string, target string) bool {
	for _, action := range actions {
		if action == target {
			return true
		}
	}
	return false
}
