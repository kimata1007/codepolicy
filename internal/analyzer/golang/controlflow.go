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
	appendSSADominatorEdges(&result, calls)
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
				if instruction.Kind == "Panic" {
					result.Coverage = "partial"
					result.Diagnostics = append(result.Diagnostics, Diagnostic{
						Code: "control_flow_panic_recovery_unmodeled", Path: file,
						Message: "panic propagation and deferred recovery outcomes are not modeled",
					})
				}
				if instruction.Target == "builtin:recover" {
					result.Coverage = "partial"
					result.Diagnostics = append(result.Diagnostics, Diagnostic{
						Code: "control_flow_recover_semantics_unmodeled", Path: file,
						Message: "recover results and their effect on panic propagation are not modeled",
					})
				}
				if instruction.Kind == "Send" || instruction.Kind == "Receive" || instruction.Kind == "Select" {
					result.Coverage = "partial"
					result.Diagnostics = append(result.Diagnostics, Diagnostic{
						Code: "control_flow_channel_scheduling_unmodeled", Path: file,
						Message: "channel blocking, readiness, and goroutine scheduling are not modeled",
					})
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
	callSitesByCaller := make(map[string][]ssaContextCallSite)
	seenCallSites := make(map[string]bool)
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
		siteID := callNode + "\x00" + call.Kind + "\x00" + call.Target + "\x00" + call.Resolution
		if seenCallSites[siteID] {
			continue
		}
		seenCallSites[siteID] = true
		callSitesByCaller[call.Caller] = append(callSitesByCaller[call.Caller], ssaContextCallSite{
			Call: call, BlockID: callNode, Key: key, Continuations: append([]string(nil), continuations[key]...),
		})
	}
	appendContextSensitiveCalls(result, calls, entries, returns, ssaBlocksByFunction, baseSSAEdges, callSitesByCaller, deferRuns, deferRunContinuations)
}

const maxCallContextDepth = 2
const maxCallContextInstances = 10000
const maxCallContextBlocks = 50000

type ssaContextCallSite struct {
	Call          Call
	BlockID       string
	Key           string
	Continuations []string
}

type ssaFunctionContext struct {
	Key      string
	Function string
	Stack    []string
	Path     []string
	Blocks   map[string]string
	Entry    string
	Exits    []string
}

type ssaContextDeferredCall struct {
	Site   ssaContextCallSite
	Callee *ssaFunctionContext
}

type ssaDeferredRunPlan struct {
	Node          string
	Continuations []string
	Calls         []ssaContextDeferredCall
	ExactOrder    bool
}

func appendContextSensitiveCalls(
	result *ControlFlowGraph,
	calls CallGraph,
	entries map[string]string,
	returns map[string][]string,
	blocksByFunction map[string][]ControlFlowBlock,
	baseEdges []ControlFlowEdge,
	callSitesByCaller map[string][]ssaContextCallSite,
	deferRuns map[string][]string,
	deferRunContinuations map[string][]string,
) {
	contexts := make(map[string]*ssaFunctionContext)
	queue := make([]string, 0)
	diagnostics := make(map[string]bool)
	contextBlocksCreated := 0
	appendDiagnostic := func(code, path, message, key string) {
		result.Coverage = "partial"
		diagnosticKey := code + "\x00" + path + "\x00" + key
		if diagnostics[diagnosticKey] {
			return
		}
		diagnostics[diagnosticKey] = true
		result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: code, Path: path, Message: message})
	}
	contextSuffix := func(stack []string) string {
		var builder strings.Builder
		for _, site := range stack {
			fmt.Fprintf(&builder, "%d:%s;", len(site), site)
		}
		return builder.String()
	}
	contextKey := func(function string, stack []string) string {
		return function + "\x00" + contextSuffix(stack)
	}
	createContext := func(function string, stack, path []string) *ssaFunctionContext {
		key := contextKey(function, stack)
		if existing := contexts[key]; existing != nil {
			return existing
		}
		if len(contexts) >= maxCallContextInstances {
			appendDiagnostic("control_flow_call_context_limit", "", "call-context expansion exceeded its configured block-instance limit", function)
			return nil
		}
		if len(stack) > 0 && contextBlocksCreated+len(blocksByFunction[function]) > maxCallContextBlocks {
			appendDiagnostic("control_flow_call_context_limit", "", "call-context expansion exceeded its configured block-instance limit", function)
			return nil
		}
		context := &ssaFunctionContext{
			Key: key, Function: function, Stack: append([]string(nil), stack...), Path: append([]string(nil), path...),
			Blocks: make(map[string]string, len(blocksByFunction[function])),
		}
		if len(stack) == 0 {
			for _, block := range blocksByFunction[function] {
				context.Blocks[block.ID] = block.ID
			}
			context.Entry = entries[function]
			context.Exits = append([]string(nil), returns[function]...)
		} else {
			contextBlocksCreated += len(blocksByFunction[function])
			suffix := contextSuffix(stack)
			for _, block := range blocksByFunction[function] {
				clone := block
				clone.ID = block.ID + "#ctx:" + suffix
				clone.CallContext = suffix
				context.Blocks[block.ID] = clone.ID
				result.Blocks = append(result.Blocks, clone)
			}
			for _, edge := range baseEdges {
				from, fromOK := context.Blocks[edge.From]
				to, toOK := context.Blocks[edge.To]
				if fromOK && toOK {
					clone := edge
					clone.From, clone.To = from, to
					result.Edges = append(result.Edges, clone)
				}
			}
			context.Entry = context.Blocks[entries[function]]
			for _, exit := range returns[function] {
				if clone := context.Blocks[exit]; clone != "" {
					context.Exits = append(context.Exits, clone)
				}
			}
		}
		contexts[key] = context
		queue = append(queue, key)
		return context
	}
	for _, function := range calls.ssaFunctions {
		createContext(function.ID, nil, []string{function.ID})
	}
	for cursor := 0; cursor < len(queue); cursor++ {
		context := contexts[queue[cursor]]
		deferred := make([]ssaContextDeferredCall, 0)
		for _, site := range callSitesByCaller[context.Function] {
			callerNode := context.Blocks[site.BlockID]
			if callerNode == "" {
				appendDiagnostic("control_flow_call_context_node_missing", site.Call.File, "a call site has no block in its function context", context.Key+site.BlockID)
				continue
			}
			switch site.Call.Kind {
			case "builtin":
				continue
			case "defer":
				if site.Call.Resolution != "exact" || entries[site.Call.Target] == "" {
					appendDiagnostic("control_flow_defer_target_unresolved", site.Call.File, "a deferred call target is not an exactly resolved in-repository function", context.Key+site.BlockID)
					continue
				}
				callee := contextForCall(site.Call.Target, site.BlockID, context, createContext, appendDiagnostic)
				if callee != nil {
					deferred = append(deferred, ssaContextDeferredCall{Site: site, Callee: callee})
				}
			case "go":
				appendDiagnostic("control_flow_goroutine_interleaving_unmodeled", site.Call.File, "goroutine scheduling and interleavings are not modeled", site.BlockID)
				if site.Call.Resolution == "exact" && entries[site.Call.Target] != "" {
					callee := contextForCall(site.Call.Target, site.BlockID, context, createContext, appendDiagnostic)
					if callee != nil {
						result.Edges = append(result.Edges, ControlFlowEdge{From: callerNode, To: callee.Entry, Kind: "go.spawn"})
					}
				}
			default:
				if site.Call.Resolution != "exact" || entries[site.Call.Target] == "" {
					switch {
					case site.Call.Resolution == "unknown" || site.Call.Kind == "dynamic":
						appendDiagnostic("control_flow_dynamic_call_unresolved", site.Call.File, "a dynamic call target cannot be resolved to an in-repository function", context.Key+callerNode)
					case site.Call.Resolution == "possible":
						appendDiagnostic("control_flow_dispatch_targets_incomplete", site.Call.File, "the call has possible dispatch targets that are not fully modeled", context.Key+callerNode)
					}
					continue
				}
				callee := contextForCall(site.Call.Target, site.BlockID, context, createContext, appendDiagnostic)
				if callee == nil || callee.Entry == "" {
					continue
				}
				result.Edges = removeControlFlowOutgoingEdges(result.Edges, callerNode)
				result.Edges = append(result.Edges, ControlFlowEdge{From: callerNode, To: callee.Entry, Kind: "call.target"})
				for _, exit := range callee.Exits {
					for _, next := range site.Continuations {
						if continuation := context.Blocks[next]; continuation != "" {
							result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: continuation, Kind: "call.return"})
						}
					}
				}
			}
		}
		if len(deferred) == 0 {
			continue
		}
		runs := deferRuns[context.Function]
		if len(runs) == 0 {
			appendDiagnostic("control_flow_defer_run_unmapped", "", "deferred calls have no mapped RunDefers instruction", context.Key)
			continue
		}
		plans := make([]ssaDeferredRunPlan, 0, len(runs))
		for _, runID := range runs {
			runNode := context.Blocks[runID]
			if runNode == "" {
				appendDiagnostic("control_flow_defer_run_unmapped", "", "a RunDefers instruction has no block in its function context", context.Key+runID)
				continue
			}
			plan := ssaDeferredRunPlan{Node: runNode, ExactOrder: true}
			for _, next := range deferRunContinuations[runID] {
				if continuation := context.Blocks[next]; continuation != "" {
					plan.Continuations = append(plan.Continuations, continuation)
				}
			}
			for _, deferredCall := range deferred {
				registration := context.Blocks[deferredCall.Site.BlockID]
				if registration == "" || !controlFlowPathExists(result.Edges, registration, runNode, "") {
					continue
				}
				plan.Calls = append(plan.Calls, deferredCall)
				if controlFlowPathExistsAvoiding(result.Edges, context.Entry, runNode, registration) ||
					controlFlowNodeRepeats(result.Edges, registration) {
					plan.ExactOrder = false
				}
			}
			if len(plan.Calls) > 0 {
				sort.Slice(plan.Calls, func(i, j int) bool {
					left, right := plan.Calls[i].Site.Call, plan.Calls[j].Site.Call
					if left.File != right.File {
						return left.File < right.File
					}
					if left.Line != right.Line {
						return left.Line < right.Line
					}
					if left.Column != right.Column {
						return left.Column < right.Column
					}
					return plan.Calls[i].Site.BlockID < plan.Calls[j].Site.BlockID
				})
				plans = append(plans, plan)
			}
		}
		for _, plan := range plans {
			result.Edges = removeControlFlowOutgoingEdges(result.Edges, plan.Node)
			if plan.ExactOrder {
				for index := len(plan.Calls) - 1; index >= 0; index-- {
					callee := plan.Calls[index].Callee
					if index == len(plan.Calls)-1 {
						result.Edges = append(result.Edges, ControlFlowEdge{From: plan.Node, To: callee.Entry, Kind: "defer.target"})
					}
					for _, exit := range callee.Exits {
						if index > 0 {
							previous := plan.Calls[index-1].Callee
							result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: previous.Entry, Kind: "defer.return"})
							continue
						}
						for _, continuation := range plan.Continuations {
							result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: continuation, Kind: "defer.return"})
						}
					}
				}
				continue
			}
			for _, deferredCall := range plan.Calls {
				result.Edges = append(result.Edges, ControlFlowEdge{From: plan.Node, To: deferredCall.Callee.Entry, Kind: "defer.target"})
			}
			for _, deferredCall := range plan.Calls {
				for _, exit := range deferredCall.Callee.Exits {
					for _, continuation := range plan.Continuations {
						result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: continuation, Kind: "defer.return"})
					}
					for _, other := range plan.Calls {
						if other.Callee.Key != deferredCall.Callee.Key {
							result.Edges = append(result.Edges, ControlFlowEdge{From: exit, To: other.Callee.Entry, Kind: "defer.return"})
						}
					}
				}
			}
			appendDiagnostic("control_flow_defer_execution_approximate", "", "conditional registration or repeated loop registration prevents exact defer ordering", context.Key+plan.Node)
		}
	}
}

func controlFlowPathExists(edges []ControlFlowEdge, from, to, avoid string) bool {
	if from == "" || to == "" || from == avoid {
		return false
	}
	if from == to {
		return true
	}
	adjacency := make(map[string][]string)
	for _, edge := range edges {
		if edge.From == avoid || edge.To == avoid {
			continue
		}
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
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	return false
}

func controlFlowPathExistsAvoiding(edges []ControlFlowEdge, from, to, avoid string) bool {
	return controlFlowPathExists(edges, from, to, avoid)
}

func controlFlowNodeRepeats(edges []ControlFlowEdge, node string) bool {
	for _, edge := range edges {
		if edge.From == node && controlFlowPathExists(edges, edge.To, node, "") {
			return true
		}
	}
	return false
}

func contextForCall(
	function, callSite string,
	caller *ssaFunctionContext,
	create func(string, []string, []string) *ssaFunctionContext,
	appendDiagnostic func(string, string, string, string),
) *ssaFunctionContext {
	stack := append(append([]string(nil), caller.Stack...), callSite)
	if len(stack) > maxCallContextDepth {
		appendDiagnostic("control_flow_call_context_depth_limited", "", "call strings beyond the configured two-site context are merged", caller.Key+callSite)
		stack = stack[len(stack)-maxCallContextDepth:]
	}
	if containsString(caller.Path, function) {
		appendDiagnostic("control_flow_recursive_context_limited", "", "recursive calls reuse a bounded call-site context", caller.Key+callSite)
	}
	path := append(append([]string(nil), caller.Path...), function)
	return create(function, stack, path)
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

const maxControlFlowDominanceEdges = 200000

func appendSSADominatorEdges(result *ControlFlowGraph, calls CallGraph) {
	created := 0
	for _, function := range calls.ssaFunctions {
		if len(function.Blocks) == 0 {
			continue
		}
		entry := function.Blocks[0].Index
		blocks := make(map[int]ssaBlockFlow, len(function.Blocks))
		predecessors := make(map[int][]int, len(function.Blocks))
		for _, block := range function.Blocks {
			blocks[block.Index] = block
			for _, successor := range block.Successors {
				predecessors[successor] = append(predecessors[successor], block.Index)
			}
		}
		reachable := map[int]bool{entry: true}
		queue := []int{entry}
		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]
			for _, successor := range blocks[current].Successors {
				if !reachable[successor] {
					reachable[successor] = true
					queue = append(queue, successor)
				}
			}
		}
		all := make(map[int]bool, len(reachable))
		for index := range reachable {
			all[index] = true
		}
		dominators := make(map[int]map[int]bool, len(reachable))
		for index := range reachable {
			if index == entry {
				dominators[index] = map[int]bool{entry: true}
			} else {
				copy := make(map[int]bool, len(all))
				for candidate := range all {
					copy[candidate] = true
				}
				dominators[index] = copy
			}
		}
		changed := true
		for changed {
			changed = false
			for _, block := range function.Blocks {
				index := block.Index
				if index == entry || !reachable[index] {
					continue
				}
				var next map[int]bool
				for _, predecessor := range predecessors[index] {
					if !reachable[predecessor] {
						continue
					}
					if next == nil {
						next = make(map[int]bool, len(dominators[predecessor]))
						for candidate := range dominators[predecessor] {
							next[candidate] = true
						}
						continue
					}
					for candidate := range next {
						if !dominators[predecessor][candidate] {
							delete(next, candidate)
						}
					}
				}
				if next == nil {
					next = map[int]bool{}
				}
				next[index] = true
				if !sameBlockSet(next, dominators[index]) {
					dominators[index] = next
					changed = true
				}
			}
		}
		candidateBlocks := make(map[int]bool)
		for _, block := range function.Blocks {
			if !block.Branch || len(block.Successors) != 2 {
				continue
			}
			for _, successor := range block.Successors {
				candidateBlocks[successor] = true
			}
		}
		for targetIndex, block := range blocks {
			if !reachable[targetIndex] {
				continue
			}
			for _, instruction := range block.Instructions {
				if instruction.Kind != "Store" {
					continue
				}
				for candidateIndex := range candidateBlocks {
					if !dominators[targetIndex][candidateIndex] {
						continue
					}
					candidate := blocks[candidateIndex]
					firstIndex := -1
					if len(candidate.Instructions) > 0 {
						firstIndex = candidate.Instructions[0].Index
					}
					result.Edges = append(result.Edges, ControlFlowEdge{
						From: fmt.Sprintf("%s#ssa:%d:%d", function.ID, candidateIndex, firstIndex),
						To:   fmt.Sprintf("%s#ssa:%d:%d", function.ID, targetIndex, instruction.Index),
						Kind: "dominates",
					})
					created++
					if created > maxControlFlowDominanceEdges {
						result.Coverage = "partial"
						result.Diagnostics = append(result.Diagnostics, Diagnostic{
							Code:    "control_flow_dominance_limit",
							Message: "the control-flow dominance relation exceeded its resource limit",
						})
						return
					}
				}
			}
		}
		// Calls are represented by their call-site block in the expanded CFG.
		// Emit dominance edges for calls only from branch successors that
		// dominate the call's own block, avoiding self-dominance edges from
		// same-block instructions.
		for targetIndex, block := range blocks {
			if !reachable[targetIndex] {
				continue
			}
			for _, instruction := range block.Instructions {
				if instruction.Kind != "Call" {
					continue
				}
				for candidateIndex := range candidateBlocks {
					if !dominators[targetIndex][candidateIndex] {
						continue
					}
					candidate := blocks[candidateIndex]
					firstIndex := -1
					if len(candidate.Instructions) > 0 {
						firstIndex = candidate.Instructions[0].Index
					}
					if candidateIndex == targetIndex && instruction.Index <= firstIndex {
						continue
					}
					result.Edges = append(result.Edges, ControlFlowEdge{
						From: fmt.Sprintf("%s#ssa:%d:%d", function.ID, candidateIndex, firstIndex),
						To:   fmt.Sprintf("%s#ssa:%d:%d", function.ID, targetIndex, instruction.Index),
						Kind: "dominates",
					})
					created++
					if created > maxControlFlowDominanceEdges {
						result.Coverage = "partial"
						result.Diagnostics = append(result.Diagnostics, Diagnostic{
							Code:    "control_flow_dominance_limit",
							Message: "the control-flow dominance relation exceeded its resource limit",
						})
						return
					}
				}
			}
		}
	}
}

func sameBlockSet(left, right map[int]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for value := range left {
		if !right[value] {
			return false
		}
	}
	return true
}
