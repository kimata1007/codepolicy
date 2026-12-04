package golang

import (
	"fmt"
	"go/token"
	"sort"

	"golang.org/x/tools/go/ssa"
)

// DataFlowGraph contains SSA value-to-operation and operation-to-value edges.
// It records intraprocedural def-use relationships without claiming to resolve
// aliases, field-sensitive state, or interprocedural propagation.
type DataFlowGraph struct {
	Values      []DataFlowValue
	Edges       []DataFlowEdge
	Diagnostics []Diagnostic
	Coverage    string
}

type DataFlowValue struct {
	ID       string
	Function string
	Kind     string
	Type     string
	File     string
	Line     int
}

type DataFlowEdge struct {
	From string
	To   string
	Kind string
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
		Message: "static in-repository arguments and single return values are linked; field aliases, transformations, multiple results, and unresolved dispatch remain incomplete",
	})
	valueIDsByFunction := make(map[string]map[ssa.Value]string)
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
			}
		}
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
				site, ok := instruction.(ssa.CallInstruction)
				if !ok || site.Common() == nil {
					continue
				}
				callee := site.Common().StaticCallee()
				calleeID := functionIDs[callee]
				calleeValueIDs := valueIDsByFunction[calleeID]
				if callee == nil || calleeID == "" || calleeValueIDs == nil {
					continue
				}
				for index, argument := range site.Common().Args {
					if index >= len(callee.Params) {
						break
					}
					from, to := callerValueIDs[argument], calleeValueIDs[callee.Params[index]]
					if from != "" && to != "" {
						graph.Edges = append(graph.Edges, DataFlowEdge{From: from, To: to, Kind: "argument"})
					}
				}
				callResult, isValue := instruction.(ssa.Value)
				if !isValue || callee.Signature == nil || callee.Signature.Results().Len() != 1 {
					continue
				}
				to := callerValueIDs[callResult]
				if to == "" {
					continue
				}
				for _, returnBlock := range callee.Blocks {
					for _, returnInstruction := range returnBlock.Instrs {
						ret, ok := returnInstruction.(*ssa.Return)
						if !ok || len(ret.Results) != 1 {
							continue
						}
						from := calleeValueIDs[ret.Results[0]]
						if from != "" {
							graph.Edges = append(graph.Edges, DataFlowEdge{From: from, To: to, Kind: "return"})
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

func functionSourceLocation(function *ssa.Function, fset *token.FileSet, analysis Analysis) (string, int) {
	position := fset.Position(function.Pos())
	if !position.IsValid() {
		return "", 0
	}
	return relativePathForPosition(analysis, position.Filename), position.Line
}
