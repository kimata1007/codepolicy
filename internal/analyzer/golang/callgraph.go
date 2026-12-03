package golang

import (
	"fmt"
	"go/ast"
	"go/types"
	"sort"
)

// CallGraph reports calls that have a statically known caller and source site.
// Dynamic and interface dispatch is retained as unresolved information.
type CallGraph struct {
	Calls       []Call
	Diagnostics []Diagnostic
	Coverage    string
}

type Call struct {
	Caller     string
	Target     string
	Kind       string
	Resolution string
	File       string
	Line       int
}

// BuildCallGraph resolves direct calls using the Go type information produced
// by Analyze. It deliberately does not treat unresolved calls as absent edges.
func BuildCallGraph(analysis Analysis) CallGraph {
	result := CallGraph{Coverage: "complete"}
	if analysis.Coverage.Syntax != "complete" || analysis.Coverage.Types != "complete" {
		result.Coverage = "partial"
	}
	functionIDs := make(map[types.Object]string)
	for _, pkg := range analysis.Packages {
		if pkg.typeInfo == nil || pkg.fileSet == nil {
			result.Coverage = "partial"
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "call_graph_missing_types", Message: "call graph requires type information for every package"})
			continue
		}
		declarationsByPosition := make(map[string]string, len(pkg.Declarations))
		for _, declaration := range pkg.Declarations {
			if declaration.Kind == "function" || declaration.Kind == "method" {
				declarationsByPosition[fmt.Sprintf("%s:%d:%s", declaration.File, declaration.Line, declaration.Name)] = declaration.ID
			}
		}
		for identifier, object := range pkg.typeInfo.Defs {
			if _, ok := object.(*types.Func); !ok {
				continue
			}
			position := pkg.fileSet.Position(identifier.Pos())
			file := relativePathFromPackage(pkg, position.Filename)
			key := fmt.Sprintf("%s:%d:%s", file, position.Line, identifier.Name)
			if id := declarationsByPosition[key]; id != "" {
				functionIDs[object] = id
			}
		}
	}

	for _, pkg := range analysis.Packages {
		if pkg.typeInfo == nil || pkg.fileSet == nil {
			continue
		}
		for _, file := range pkg.astFiles {
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil {
					continue
				}
				callerObject := pkg.typeInfo.Defs[function.Name]
				caller := functionIDs[callerObject]
				if caller == "" {
					result.Coverage = "partial"
					continue
				}
				asyncKinds := make(map[*ast.CallExpr]string)
				ast.Inspect(function.Body, func(node ast.Node) bool {
					switch statement := node.(type) {
					case *ast.GoStmt:
						asyncKinds[statement.Call] = "go"
					case *ast.DeferStmt:
						asyncKinds[statement.Call] = "defer"
					}
					return true
				})
				ast.Inspect(function.Body, func(node ast.Node) bool {
					if _, nested := node.(*ast.FuncLit); nested {
						result.Coverage = "partial"
						position := pkg.fileSet.Position(node.Pos())
						result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "nested_function_unresolved", Path: relativePathFromPackage(pkg, position.Filename), Message: "calls inside function literals are not assigned to a call-graph node"})
						return false
					}
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					position := pkg.fileSet.Position(call.Pos())
					item := Call{Caller: caller, Kind: "direct", Resolution: "unresolved", File: relativePathFromPackage(pkg, position.Filename), Line: position.Line}
					if kind := asyncKinds[call]; kind != "" {
						item.Kind = kind
					}
					object := calledObject(pkg.typeInfo, call.Fun)
					if object == nil {
						item.Kind, item.Resolution = "dynamic", "unknown"
						result.Coverage = "partial"
					} else if selection, ok := call.Fun.(*ast.SelectorExpr); ok && isInterfaceSelection(pkg.typeInfo, selection) {
						item.Kind, item.Resolution = "interface", "possible"
						item.Target = qualifiedObjectName(object)
						result.Coverage = "partial"
					} else if target := functionIDs[object]; target != "" {
						item.Target, item.Resolution = target, "exact"
					} else if function, ok := object.(*types.Func); ok {
						item.Target, item.Resolution = qualifiedObjectName(function), "external"
					} else {
						item.Kind, item.Resolution = "dynamic", "unknown"
						result.Coverage = "partial"
					}
					result.Calls = append(result.Calls, item)
					return true
				})
			}
		}
	}
	sort.Slice(result.Calls, func(i, j int) bool {
		left, right := result.Calls[i], result.Calls[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.Caller != right.Caller {
			return left.Caller < right.Caller
		}
		return left.Target < right.Target
	})
	sort.Slice(result.Diagnostics, func(i, j int) bool {
		if result.Diagnostics[i].Path == result.Diagnostics[j].Path {
			return result.Diagnostics[i].Code < result.Diagnostics[j].Code
		}
		return result.Diagnostics[i].Path < result.Diagnostics[j].Path
	})
	return result
}

func calledObject(info *types.Info, expression ast.Expr) types.Object {
	switch expression := expression.(type) {
	case *ast.Ident:
		return info.Uses[expression]
	case *ast.SelectorExpr:
		if selection := info.Selections[expression]; selection != nil {
			return selection.Obj()
		}
		return info.Uses[expression.Sel]
	case *ast.IndexExpr:
		return calledObject(info, expression.X)
	case *ast.IndexListExpr:
		return calledObject(info, expression.X)
	case *ast.ParenExpr:
		return calledObject(info, expression.X)
	default:
		return nil
	}
}

func isInterfaceSelection(info *types.Info, expression *ast.SelectorExpr) bool {
	selection := info.Selections[expression]
	if selection == nil || selection.Kind() == types.MethodExpr {
		return false
	}
	_, ok := selection.Recv().Underlying().(*types.Interface)
	return ok
}

func qualifiedObjectName(object types.Object) string {
	if object.Pkg() == nil {
		return object.Name()
	}
	return object.Pkg().Path() + "." + object.Name()
}

func relativePathFromPackage(pkg Package, filename string) string {
	return pkg.sourcePaths[filename]
}
