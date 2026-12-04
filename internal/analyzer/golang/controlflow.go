package golang

import (
	"fmt"
	"go/ast"
	"sort"

	"golang.org/x/tools/go/cfg"
)

// ControlFlowGraph contains deterministic per-function CFG blocks and edges.
// Call sites remain linked to the interprocedural call graph through Calls.
type ControlFlowGraph struct {
	Functions   []ControlFlowFunction
	Blocks      []ControlFlowBlock
	Edges       []ControlFlowEdge
	Calls       []Call
	Diagnostics []Diagnostic
	Coverage    string
}

type ControlFlowFunction struct {
	ID         string
	Name       string
	File       string
	Line       int
	EntryBlock string
	ExitBlocks []string
}

type ControlFlowBlock struct {
	ID       string
	Function string
	Index    int
	Kind     string
	File     string
	Line     int
	Return   bool
	Actions  []string
}

type ControlFlowEdge struct {
	From string
	To   string
	Kind string
}

// BuildControlFlow builds a CFG for each Go function and function literal.
// It preserves branch, loop, defer, return, and call-site structure without
// claiming to model panic recovery or condition truth values.
func BuildControlFlow(analysis Analysis, calls CallGraph) ControlFlowGraph {
	result := ControlFlowGraph{Coverage: "complete", Calls: append([]Call(nil), calls.Calls...)}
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
				appendFunctionCFG(&result, pkg, id, function.Name.Name, function.Body)
				literalIndex := 0
				ast.Inspect(function.Body, func(node ast.Node) bool {
					literal, ok := node.(*ast.FuncLit)
					if !ok {
						return true
					}
					literalIndex++
					literalPos := pkg.fileSet.Position(literal.Pos())
					literalID := fmt.Sprintf("%s#literal:%d:%d:%d", fileName, literalPos.Line, literalPos.Column, literalIndex)
					appendFunctionCFG(&result, pkg, literalID, "<function literal>", literal.Body)
					return true
				})
			}
		}
	}
	sort.Slice(result.Functions, func(i, j int) bool { return result.Functions[i].ID < result.Functions[j].ID })
	sort.Slice(result.Blocks, func(i, j int) bool { return result.Blocks[i].ID < result.Blocks[j].ID })
	sort.Slice(result.Edges, func(i, j int) bool {
		if result.Edges[i].From != result.Edges[j].From {
			return result.Edges[i].From < result.Edges[j].From
		}
		if result.Edges[i].To != result.Edges[j].To {
			return result.Edges[i].To < result.Edges[j].To
		}
		return result.Edges[i].Kind < result.Edges[j].Kind
	})
	sort.Slice(result.Diagnostics, func(i, j int) bool {
		if result.Diagnostics[i].Path != result.Diagnostics[j].Path {
			return result.Diagnostics[i].Path < result.Diagnostics[j].Path
		}
		return result.Diagnostics[i].Code < result.Diagnostics[j].Code
	})
	return result
}

func appendFunctionCFG(result *ControlFlowGraph, pkg Package, id, name string, body *ast.BlockStmt) {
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
