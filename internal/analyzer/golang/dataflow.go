package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// DataFlowGraph contains SSA value-to-operation, operation-to-value, and
// supported interprocedural and local memory-flow edges. It does not claim to
// resolve arbitrary aliases, heap objects, or path-sensitive memory state.
type DataFlowGraph struct {
	Values      []DataFlowValue
	Edges       []DataFlowEdge
	Diagnostics []Diagnostic
	Coverage    string
}

type DataFlowValue struct {
	ID                string
	Function          string
	Kind              string
	Type              string
	File              string
	Line              int
	FieldOwnerPackage string
	FieldOwnerType    string
}

type DataFlowEdge struct {
	From        string
	To          string
	Kind        string
	OperationID string
}

// BuildDataFlow returns the SSA def-use graph built with the call graph.
func BuildDataFlow(_ Analysis, calls CallGraph) DataFlowGraph {
	graph := calls.dataFlow
	graph.Values = append([]DataFlowValue(nil), graph.Values...)
	graph.Edges = append([]DataFlowEdge(nil), graph.Edges...)
	graph.Diagnostics = append([]Diagnostic(nil), graph.Diagnostics...)
	return graph
}

func snapshotSSADataFlow(functions []*ssa.Function, functionIDs map[*ssa.Function]string, fset *token.FileSet, analysis Analysis) DataFlowGraph {
	graph := DataFlowGraph{Coverage: "partial"}
	graph.Diagnostics = append(graph.Diagnostics, Diagnostic{
		Code:    "data_flow_interprocedural_unmodeled",
		Message: "static in-repository calls, closure captures, SSA merges, local fields, and direct pointer field aliases are linked; heap aliases, path-sensitive memory state, transformations, and unresolved dispatch remain incomplete",
	})
	valueIDsByFunction := make(map[string]map[ssa.Value]string)
	localPointerAliasesByFunction := make(map[string]map[ssa.Value][]ssa.Value)
	for _, function := range functions {
		functionID := functionIDs[function]
		if functionID == "" || len(function.Blocks) == 0 {
			continue
		}
		valueIDs := make(map[ssa.Value]string)
		addValue := func(value ssa.Value, id, kind string) string {
			if value == nil {
				return ""
			}
			if existing := valueIDs[value]; existing != "" {
				return existing
			}
			valueIDs[value] = id
			position := fset.Position(value.Pos())
			file := ""
			line := 0
			if position.IsValid() {
				file = relativePathForPosition(analysis, position.Filename)
				line = position.Line
			}
			if file == "" {
				file, line = functionSourceLocation(function, fset, analysis)
			}
			graph.Values = append(graph.Values, DataFlowValue{ID: id, Function: functionID, Kind: kind, Type: value.Type().String(), File: file, Line: line})
			return id
		}
		for index, parameter := range function.Params {
			addValue(parameter, fmt.Sprintf("%s#value:param:%d", functionID, index), "parameter")
		}
		for index, freeVariable := range function.FreeVars {
			addValue(freeVariable, fmt.Sprintf("%s#value:freevar:%d", functionID, index), "free_variable")
		}
		for _, block := range function.Blocks {
			for instructionIndex, instruction := range block.Instrs {
				if value, ok := instruction.(ssa.Value); ok {
					addValue(value, fmt.Sprintf("%s#value:%d:%d", functionID, block.Index, instructionIndex), "instruction_result")
				}
			}
		}
		localPointerAliases := make(map[ssa.Value][]ssa.Value)
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				store, ok := instruction.(*ssa.Store)
				if !ok {
					continue
				}
				slot, ok := store.Addr.(*ssa.Alloc)
				if !ok {
					continue
				}
				if _, isPointer := store.Val.Type().Underlying().(*types.Pointer); isPointer {
					localPointerAliases[slot] = append(localPointerAliases[slot], store.Val)
				}
			}
		}
		localPointerAliasesByFunction[functionID] = localPointerAliases
		for _, block := range function.Blocks {
			for instructionIndex, instruction := range block.Instrs {
				operationID := fmt.Sprintf("%s#ssa:%d:%d", functionID, block.Index, instructionIndex)
				operands := instruction.Operands(nil)
				for operandIndex, operand := range operands {
					if operand == nil || *operand == nil {
						continue
					}
					value := *operand
					kind := "input"
					switch value.(type) {
					case *ssa.Const:
						kind = "constant"
					case *ssa.Global:
						kind = "global"
					case *ssa.Function:
						kind = "function"
					}
					valueID := valueIDs[value]
					if valueID == "" {
						valueID = fmt.Sprintf("%s#value:input:%d:%d:%d", functionID, block.Index, instructionIndex, operandIndex)
						addValue(value, valueID, kind)
					}
					graph.Edges = append(graph.Edges, DataFlowEdge{From: valueID, To: operationID, Kind: "value.use"})
				}
				if value, ok := instruction.(ssa.Value); ok {
					if valueID := valueIDs[value]; valueID != "" {
						graph.Edges = append(graph.Edges, DataFlowEdge{From: operationID, To: valueID, Kind: "value.definition"})
					}
				}
				switch instruction := instruction.(type) {
				case *ssa.Phi:
					resultID := valueIDs[instruction]
					for _, incoming := range instruction.Edges {
						if sourceID := valueIDs[incoming]; sourceID != "" && resultID != "" {
							graph.Edges = append(graph.Edges, DataFlowEdge{From: sourceID, To: resultID, Kind: "value.merge"})
						}
					}
				case *ssa.UnOp:
					if instruction.Op == token.MUL {
						cellIDs := localFieldCellIDs(functionID, instruction.X, valueIDs, localPointerAliases)
						resultID := valueIDs[instruction]
						if resultID != "" {
							for _, cellID := range cellIDs {
								addDataFlowCell(&graph, cellID, functionID, instruction.X, function, fset, analysis)
								kind := "field.load"
								if strings.Contains(cellID, "#memory:") {
									kind = "memory.load"
								}
								graph.Edges = append(graph.Edges, DataFlowEdge{From: cellID, To: resultID, Kind: kind})
							}
						}
					} else {
						addSSAValueTransformation(&graph, instruction, valueIDs)
					}
				case *ssa.BinOp, *ssa.Convert, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface, *ssa.TypeAssert, *ssa.Slice, *ssa.Field, *ssa.Index, *ssa.Lookup, *ssa.Extract, *ssa.Call:
					addSSAValueTransformation(&graph, instruction, valueIDs)
				case *ssa.Store:
					cellIDs := localFieldCellIDs(functionID, instruction.Addr, valueIDs, localPointerAliases)
					valueID := valueIDs[instruction.Val]
					if valueID != "" {
						for _, cellID := range cellIDs {
							addDataFlowCell(&graph, cellID, functionID, instruction.Addr, function, fset, analysis)
							kind := "field.store"
							if strings.Contains(cellID, "#memory:") {
								kind = "memory.store"
							}
							graph.Edges = append(graph.Edges, DataFlowEdge{From: valueID, To: cellID, Kind: kind, OperationID: operationID})
						}
					}
				}
			}
		}
		appendDirectParameterCallArguments(&graph, function, functionID, analysis, valueIDs)
		valueIDsByFunction[functionID] = valueIDs
	}
	for _, caller := range functions {
		callerID := functionIDs[caller]
		callerValueIDs := valueIDsByFunction[callerID]
		if callerID == "" || callerValueIDs == nil {
			continue
		}
		for _, block := range caller.Blocks {
			for _, instruction := range block.Instrs {
				closure, ok := instruction.(*ssa.MakeClosure)
				if !ok {
					continue
				}
				callee, ok := closure.Fn.(*ssa.Function)
				if !ok {
					continue
				}
				calleeValueIDs := valueIDsByFunction[functionIDs[callee]]
				for index, binding := range closure.Bindings {
					if index >= len(callee.FreeVars) {
						break
					}
					from, to := callerValueIDs[binding], calleeValueIDs[callee.FreeVars[index]]
					if from != "" && to != "" {
						graph.Edges = append(graph.Edges, DataFlowEdge{From: from, To: to, Kind: "closure.capture"})
					}
					if _, pointer := binding.Type().Underlying().(*types.Pointer); !pointer {
						continue
					}
					calleeID := functionIDs[callee]
					callerRoots := localFieldRootIDs(callerID, binding, callerValueIDs, localPointerAliasesByFunction[callerID])
					calleeRoots := localFieldRootIDs(calleeID, callee.FreeVars[index], calleeValueIDs, localPointerAliasesByFunction[calleeID])
					for _, callerRoot := range callerRoots {
						callerCell := fmt.Sprintf("%s#memory:%s", callerID, callerRoot)
						addMemoryCell(&graph, callerCell, callerID, binding, caller, fset, analysis)
						for _, calleeRoot := range calleeRoots {
							calleeCell := fmt.Sprintf("%s#memory:%s", calleeID, calleeRoot)
							if !hasDataFlowValue(graph.Values, calleeCell) {
								continue
							}
							graph.Edges = append(graph.Edges,
								DataFlowEdge{From: callerCell, To: calleeCell, Kind: "memory.alias"},
								DataFlowEdge{From: calleeCell, To: callerCell, Kind: "memory.alias"},
							)
						}
					}
				}
			}
		}
		for _, block := range caller.Blocks {
			for _, instruction := range block.Instrs {
				site, ok := instruction.(ssa.CallInstruction)
				if !ok || site.Common() == nil {
					continue
				}
				callee := site.Common().StaticCallee()
				calleeID := functionIDs[callee]
				calleeValueIDs := valueIDsByFunction[calleeID]
				if callee == nil || calleeID == "" || calleeValueIDs == nil {
					position := fset.Position(site.Pos())
					path := ""
					if position.IsValid() {
						path = relativePathForPosition(analysis, position.Filename)
					}
					if callee == nil {
						graph.Diagnostics = append(graph.Diagnostics, Diagnostic{
							Code: "data_flow_unresolved_dispatch", Path: path,
							Message: "the call target is not statically resolved, so target-specific parameter, return, and memory effects are unknown",
						})
					} else {
						graph.Diagnostics = append(graph.Diagnostics, Diagnostic{
							Code: "data_flow_external_call_effects_unmodeled", Path: path,
							Message: "the call result conservatively follows its data inputs, but external memory and global side effects are not modeled",
						})
					}
					continue
				}
				for index, argument := range site.Common().Args {
					if index >= len(callee.Params) {
						break
					}
					parameter := callee.Params[index]
					from, to := callerValueIDs[argument], calleeValueIDs[parameter]
					if from != "" && to != "" {
						graph.Edges = append(graph.Edges, DataFlowEdge{From: from, To: to, Kind: "argument"})
					}
					if _, isPointer := argument.Type().Underlying().(*types.Pointer); !isPointer {
						continue
					}
					roots := localFieldRootIDs(callerID, argument, callerValueIDs, localPointerAliasesByFunction[callerID])
					if len(roots) == 0 {
						continue
					}
					parameterID := calleeValueIDs[parameter]
					addInterproceduralMemoryAliases(&graph, callerID, calleeID, roots, []string{parameterID})
					parameterPrefix := fmt.Sprintf("%s#field:%s:", calleeID, parameterID)
					for _, value := range graph.Values {
						if value.Function != calleeID || value.Kind != "field" || !strings.HasPrefix(value.ID, parameterPrefix) {
							continue
						}
						fieldSuffix := strings.TrimPrefix(value.ID, parameterPrefix)
						for _, rootID := range roots {
							callerFieldID := fmt.Sprintf("%s#field:%s:%s", callerID, rootID, fieldSuffix)
							addAliasedFieldCell(&graph, callerFieldID, callerID, rootID, value, graph.Values)
							graph.Edges = append(graph.Edges, DataFlowEdge{From: callerFieldID, To: value.ID, Kind: "field.alias"})
							graph.Edges = append(graph.Edges, DataFlowEdge{From: value.ID, To: callerFieldID, Kind: "field.alias"})
						}
					}
				}
				callResult, isValue := instruction.(ssa.Value)
				if !isValue || callee.Signature == nil {
					continue
				}
				resultCount := callee.Signature.Results().Len()
				if resultCount == 0 {
					continue
				}
				destinations := make([]string, resultCount)
				if resultCount == 1 {
					destinations[0] = callerValueIDs[callResult]
				} else {
					for _, callerBlock := range caller.Blocks {
						for _, callerInstruction := range callerBlock.Instrs {
							extract, ok := callerInstruction.(*ssa.Extract)
							if ok && extract.Tuple == callResult && extract.Index >= 0 && extract.Index < resultCount {
								destinations[extract.Index] = callerValueIDs[extract]
							}
						}
					}
				}
				for _, returnBlock := range callee.Blocks {
					for _, returnInstruction := range returnBlock.Instrs {
						ret, ok := returnInstruction.(*ssa.Return)
						if !ok || len(ret.Results) != resultCount {
							continue
						}
						for resultIndex, result := range ret.Results {
							from, to := calleeValueIDs[result], destinations[resultIndex]
							if from != "" && to != "" {
								graph.Edges = append(graph.Edges, DataFlowEdge{From: from, To: to, Kind: "return"})
							}
							if to != "" {
								if _, isPointer := result.Type().Underlying().(*types.Pointer); isPointer {
									roots := localFieldRootIDs(calleeID, result, calleeValueIDs, localPointerAliasesByFunction[calleeID])
									addInterproceduralFieldAliases(&graph, callerID, calleeID, []string{to}, roots)
									addInterproceduralMemoryAliases(&graph, callerID, calleeID, []string{to}, roots)
								}
							}
						}
					}
				}
			}
		}
	}
	sort.Slice(graph.Values, func(i, j int) bool { return graph.Values[i].ID < graph.Values[j].ID })
	sort.Slice(graph.Edges, func(i, j int) bool {
		if graph.Edges[i].From != graph.Edges[j].From {
			return graph.Edges[i].From < graph.Edges[j].From
		}
		if graph.Edges[i].To != graph.Edges[j].To {
			return graph.Edges[i].To < graph.Edges[j].To
		}
		return graph.Edges[i].Kind < graph.Edges[j].Kind
	})
	return graph
}

// appendDirectParameterCallArguments records source-level call arguments that
// are a direct identifier reference to one of the containing function's
// parameters. This preserves the identity proof for variadic calls, whose SSA
// lowering may package arguments into a slice and otherwise hide the direct
// source argument from a call's operand list.
func appendDirectParameterCallArguments(graph *DataFlowGraph, function *ssa.Function, functionID string, analysis Analysis, valueIDs map[ssa.Value]string) {
	syntax, ok := function.Syntax().(*ast.FuncDecl)
	if !ok || syntax.Body == nil || function.Pkg == nil || function.Pkg.Pkg == nil {
		return
	}
	var sourcePackage *Package
	for index := range analysis.Packages {
		if analysis.Packages[index].ImportPath == function.Pkg.Pkg.Path() {
			sourcePackage = &analysis.Packages[index]
			break
		}
	}
	if sourcePackage == nil || sourcePackage.typeInfo == nil || sourcePackage.fileSet == nil {
		return
	}
	parameters := make(map[types.Object]string, len(function.Params))
	parameterIndex := 0
	if syntax.Recv != nil {
		for _, field := range syntax.Recv.List {
			for _, name := range field.Names {
				if parameterIndex < len(function.Params) {
					parameters[sourcePackage.typeInfo.Defs[name]] = valueIDs[function.Params[parameterIndex]]
					parameterIndex++
				}
			}
		}
	}
	for _, field := range syntax.Type.Params.List {
		for _, name := range field.Names {
			if parameterIndex < len(function.Params) {
				if object := sourcePackage.typeInfo.Defs[name]; object != nil {
					parameters[object] = valueIDs[function.Params[parameterIndex]]
				}
				parameterIndex++
			}
		}
	}
	if len(parameters) == 0 {
		return
	}
	operations := make(map[token.Pos]string)
	operationsByLine := make(map[int][]token.Pos)
	for _, block := range function.Blocks {
		for instructionIndex, instruction := range block.Instrs {
			if _, ok := instruction.(*ssa.Call); !ok {
				continue
			}
			operationID := fmt.Sprintf("%s#ssa:%d:%d", functionID, block.Index, instructionIndex)
			operations[instruction.Pos()] = operationID
			if position := sourcePackage.fileSet.Position(instruction.Pos()); position.IsValid() {
				operationsByLine[position.Line] = append(operationsByLine[position.Line], instruction.Pos())
			}
		}
	}
	ast.Inspect(syntax.Body, func(node ast.Node) bool {
		if _, nested := node.(*ast.FuncLit); nested {
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		operationID := operations[call.Pos()]
		if operationID == "" {
			position := sourcePackage.fileSet.Position(call.Pos())
			candidates := operationsByLine[position.Line]
			bestDistance := int(^uint(0) >> 1)
			ambiguous := false
			for _, candidate := range candidates {
				distance := int(candidate - call.Pos())
				if distance < 0 {
					distance = -distance
				}
				if distance < bestDistance {
					bestDistance = distance
					operationID = operations[candidate]
					ambiguous = false
				} else if distance == bestDistance {
					ambiguous = true
				}
			}
			if ambiguous {
				operationID = ""
			}
		}
		if operationID == "" {
			return true
		}
		for _, argument := range call.Args {
			identifier, ok := argument.(*ast.Ident)
			if !ok {
				continue
			}
			if parameterID := parameters[sourcePackage.typeInfo.Uses[identifier]]; parameterID != "" {
				graph.Edges = append(graph.Edges, DataFlowEdge{From: parameterID, To: operationID, Kind: "direct_call_argument"})
			}
		}
		return true
	})
}
func addSSAValueTransformation(graph *DataFlowGraph, instruction ssa.Instruction, valueIDs map[ssa.Value]string) {
	result, ok := instruction.(ssa.Value)
	if !ok {
		return
	}
	resultID := valueIDs[result]
	if resultID == "" {
		return
	}
	for _, operand := range instruction.Operands(nil) {
		if operand == nil || *operand == nil {
			continue
		}
		switch (*operand).(type) {
		case *ssa.Function, *ssa.Builtin:
			continue
		}
		if sourceID := valueIDs[*operand]; sourceID != "" {
			graph.Edges = append(graph.Edges, DataFlowEdge{From: sourceID, To: resultID, Kind: "value.transform"})
		}
	}
}

// localFieldCellIDs identifies fields reached through local allocations,
// parameters, pointers stored in local pointer slots, and SSA phi nodes. Static
// pointer arguments are linked to caller allocations when both sides are known.
func localFieldCellIDs(functionID string, address ssa.Value, valueIDs map[ssa.Value]string, aliases map[ssa.Value][]ssa.Value) []string {
	switch address := address.(type) {
	case *ssa.FieldAddr:
		var cells []string
		for _, root := range localFieldRootIDs(functionID, address.X, valueIDs, aliases) {
			cells = append(cells, fmt.Sprintf("%s#field:%s:%d", functionID, root, address.Field))
		}
		return uniqueIDs(cells)
	case *ssa.IndexAddr:
		index := "*"
		if constant, ok := address.Index.(*ssa.Const); ok && constant.Value != nil {
			index = constant.Value.ExactString()
		}
		var cells []string
		for _, root := range localFieldRootIDs(functionID, address.X, valueIDs, aliases) {
			cells = append(cells, fmt.Sprintf("%s#index:%s:%s", functionID, root, index))
		}
		return uniqueIDs(cells)
	default:
		if _, pointer := address.Type().Underlying().(*types.Pointer); !pointer {
			return nil
		}
		var cells []string
		for _, root := range localFieldRootIDs(functionID, address, valueIDs, aliases) {
			cells = append(cells, fmt.Sprintf("%s#memory:%s", functionID, root))
		}
		return uniqueIDs(cells)
	}
}

func localFieldRootIDs(functionID string, value ssa.Value, valueIDs map[ssa.Value]string, aliases map[ssa.Value][]ssa.Value) []string {
	switch value := value.(type) {
	case *ssa.Alloc:
		if id := valueIDs[value]; id != "" {
			return []string{id}
		}
	case *ssa.Call, *ssa.Extract:
		if id := valueIDs[value]; id != "" {
			return []string{id}
		}
	case *ssa.Parameter:
		if id := valueIDs[value]; id != "" {
			return []string{id}
		}
	case *ssa.FreeVar:
		if id := valueIDs[value]; id != "" {
			return []string{id}
		}
	case *ssa.FieldAddr:
		return localFieldCellIDs(functionID, value, valueIDs, aliases)
	case *ssa.IndexAddr:
		return localFieldCellIDs(functionID, value, valueIDs, aliases)
	case *ssa.Phi:
		var roots []string
		for _, incoming := range value.Edges {
			roots = append(roots, localFieldRootIDs(functionID, incoming, valueIDs, aliases)...)
		}
		return uniqueIDs(roots)
	case *ssa.ChangeType:
		return localFieldRootIDs(functionID, value.X, valueIDs, aliases)
	case *ssa.ChangeInterface:
		return localFieldRootIDs(functionID, value.X, valueIDs, aliases)
	case *ssa.UnOp:
		if value.Op == token.MUL {
			var roots []string
			for _, target := range aliases[value.X] {
				roots = append(roots, localFieldRootIDs(functionID, target, valueIDs, aliases)...)
			}
			return uniqueIDs(roots)
		}
	}
	return nil
}

func uniqueIDs(values []string) []string {
	if len(values) < 2 {
		return values
	}
	sort.Strings(values)
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func addAliasedFieldCell(graph *DataFlowGraph, id, functionID, rootID string, target DataFlowValue, values []DataFlowValue) {
	for _, value := range values {
		if value.ID == id {
			return
		}
	}
	for _, value := range values {
		if value.ID == rootID {
			graph.Values = append(graph.Values, DataFlowValue{ID: id, Function: functionID, Kind: "field", Type: target.Type, File: value.File, Line: value.Line, FieldOwnerPackage: target.FieldOwnerPackage, FieldOwnerType: target.FieldOwnerType})
			return
		}
	}
	graph.Values = append(graph.Values, DataFlowValue{ID: id, Function: functionID, Kind: "field", Type: target.Type, File: target.File, Line: target.Line, FieldOwnerPackage: target.FieldOwnerPackage, FieldOwnerType: target.FieldOwnerType})
}

func addInterproceduralFieldAliases(graph *DataFlowGraph, callerID, calleeID string, callerRoots, calleeRoots []string) {
	calleeFields := append([]DataFlowValue(nil), graph.Values...)
	for _, calleeRoot := range calleeRoots {
		prefix := fmt.Sprintf("%s#field:%s:", calleeID, calleeRoot)
		for _, value := range calleeFields {
			if value.Function != calleeID || value.Kind != "field" || !strings.HasPrefix(value.ID, prefix) {
				continue
			}
			suffix := strings.TrimPrefix(value.ID, prefix)
			for _, callerRoot := range callerRoots {
				callerFieldID := fmt.Sprintf("%s#field:%s:%s", callerID, callerRoot, suffix)
				addAliasedFieldCell(graph, callerFieldID, callerID, callerRoot, value, graph.Values)
				graph.Edges = append(graph.Edges, DataFlowEdge{From: callerFieldID, To: value.ID, Kind: "field.alias"})
				graph.Edges = append(graph.Edges, DataFlowEdge{From: value.ID, To: callerFieldID, Kind: "field.alias"})
			}
		}
	}
}

func addInterproceduralMemoryAliases(graph *DataFlowGraph, callerID, calleeID string, callerRoots, calleeRoots []string) {
	calleeCells := append([]DataFlowValue(nil), graph.Values...)
	for _, calleeRoot := range calleeRoots {
		calleeCellID := fmt.Sprintf("%s#memory:%s", calleeID, calleeRoot)
		var target *DataFlowValue
		for index := range calleeCells {
			if calleeCells[index].ID == calleeCellID && calleeCells[index].Kind == "memory_cell" {
				value := calleeCells[index]
				target = &value
				break
			}
		}
		if target == nil {
			continue
		}
		for _, callerRoot := range callerRoots {
			callerCellID := fmt.Sprintf("%s#memory:%s", callerID, callerRoot)
			addAliasedMemoryCell(graph, callerCellID, callerID, callerRoot, *target)
			graph.Edges = append(graph.Edges,
				DataFlowEdge{From: callerCellID, To: calleeCellID, Kind: "memory.alias"},
				DataFlowEdge{From: calleeCellID, To: callerCellID, Kind: "memory.alias"},
			)
		}
	}
}

func addAliasedMemoryCell(graph *DataFlowGraph, id, functionID, rootID string, target DataFlowValue) {
	if hasDataFlowValue(graph.Values, id) {
		return
	}
	value := DataFlowValue{ID: id, Function: functionID, Kind: "memory_cell", Type: target.Type, File: target.File, Line: target.Line}
	for _, root := range graph.Values {
		if root.ID == rootID {
			value.File, value.Line = root.File, root.Line
			break
		}
	}
	graph.Values = append(graph.Values, value)
}

func addFieldCell(graph *DataFlowGraph, id, functionID string, address ssa.Value, function *ssa.Function, fset *token.FileSet, analysis Analysis) {
	for _, value := range graph.Values {
		if value.ID == id {
			return
		}
	}
	position := fset.Position(address.Pos())
	file, line := "", 0
	if position.IsValid() {
		file, line = relativePathForPosition(analysis, position.Filename), position.Line
	}
	if file == "" {
		file, line = functionSourceLocation(function, fset, analysis)
	}
	ownerPackage, ownerType := fieldOwner(address)
	graph.Values = append(graph.Values, DataFlowValue{ID: id, Function: functionID, Kind: "field", Type: address.Type().String(), File: file, Line: line, FieldOwnerPackage: ownerPackage, FieldOwnerType: ownerType})
}

func fieldOwner(address ssa.Value) (string, string) {
	field, ok := address.(*ssa.FieldAddr)
	if !ok {
		return "", ""
	}
	receiver := types.Unalias(field.X.Type())
	pointer, ok := receiver.(*types.Pointer)
	if !ok {
		return "", ""
	}
	named, ok := types.Unalias(pointer.Elem()).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return "", ""
	}
	return named.Obj().Pkg().Path(), named.Obj().Name()
}

func addDataFlowCell(graph *DataFlowGraph, id, functionID string, address ssa.Value, function *ssa.Function, fset *token.FileSet, analysis Analysis) {
	if !strings.Contains(id, "#memory:") {
		addFieldCell(graph, id, functionID, address, function, fset, analysis)
		return
	}
	addMemoryCell(graph, id, functionID, address, function, fset, analysis)
}

func addMemoryCell(graph *DataFlowGraph, id, functionID string, address ssa.Value, function *ssa.Function, fset *token.FileSet, analysis Analysis) {
	if hasDataFlowValue(graph.Values, id) {
		return
	}
	position := fset.Position(address.Pos())
	file, line := "", 0
	if position.IsValid() {
		file, line = relativePathForPosition(analysis, position.Filename), position.Line
	}
	if file == "" {
		file, line = functionSourceLocation(function, fset, analysis)
	}
	typeName := address.Type().String()
	if pointer, ok := address.Type().Underlying().(*types.Pointer); ok {
		typeName = pointer.Elem().String()
	}
	graph.Values = append(graph.Values, DataFlowValue{ID: id, Function: functionID, Kind: "memory_cell", Type: typeName, File: file, Line: line})
}

func hasDataFlowValue(values []DataFlowValue, id string) bool {
	for _, value := range values {
		if value.ID == id {
			return true
		}
	}
	return false
}

func functionSourceLocation(function *ssa.Function, fset *token.FileSet, analysis Analysis) (string, int) {
	position := fset.Position(function.Pos())
	if !position.IsValid() {
		return "", 0
	}
	return relativePathForPosition(analysis, position.Filename), position.Line
}
