package golang

import (
	"fmt"
	"go/ast"
	"go/types"
	"sort"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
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
	Column     int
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
						return false
					}
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					position := pkg.fileSet.Position(call.Lparen)
					item := Call{Caller: caller, Kind: "direct", Resolution: "unresolved", File: relativePathFromPackage(pkg, position.Filename), Line: position.Line, Column: position.Column}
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
	ssaCalls, diagnostics, coverage := buildSSAEdges(analysis)
	result.Calls = mergeCalls(result.Calls, ssaCalls)
	result.Calls = discardResolvedUnknownCalls(result.Calls)
	result.Diagnostics = append(result.Diagnostics, diagnostics...)
	if coverage != "complete" {
		result.Coverage = "partial"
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

// buildSSAEdges supplements syntax-level call sites with CHA targets. SSA gives
// function literals their own callers, while CHA resolves concrete
// implementations for interface calls whose receiver types occur in the
// loaded program. It does not claim to resolve arbitrary reflection or values
// loaded from outside the repository.
func buildSSAEdges(analysis Analysis) (calls []Call, diagnostics []Diagnostic, coverage string) {
	coverage = "complete"
	defer func() {
		if recover() != nil {
			diagnostics = append(diagnostics, Diagnostic{Code: "ssa_build_failed", Message: "SSA call-graph construction failed"})
			calls = nil
			coverage = "partial"
		}
	}()
	if len(analysis.Packages) == 0 {
		return nil, nil, "complete"
	}
	fset := analysis.Packages[0].fileSet
	if fset == nil {
		return nil, []Diagnostic{{Code: "ssa_missing_fileset", Message: "SSA construction requires a shared Go file set"}}, "partial"
	}
	program := ssa.NewProgram(fset, ssa.InstantiateGenerics)
	functionIDs := make(map[*ssa.Function]string)
	functionList := make([]*ssa.Function, 0)
	createdPackages := make(map[*types.Package]bool)
	var importedPackages []*types.Package
	for _, pkg := range analysis.Packages {
		if !pkg.TypeChecked || pkg.typesPackage == nil || pkg.typeInfo == nil {
			diagnostics = append(diagnostics, Diagnostic{Code: "ssa_missing_types", Message: "SSA construction requires complete type information for every package"})
			return nil, diagnostics, "partial"
		}
		program.CreatePackage(pkg.typesPackage, pkg.astFiles, pkg.typeInfo, true)
		createdPackages[pkg.typesPackage] = true
		importedPackages = append(importedPackages, pkg.typesPackage.Imports()...)
	}
	for len(importedPackages) > 0 {
		imported := importedPackages[0]
		importedPackages = importedPackages[1:]
		if imported == nil || createdPackages[imported] {
			continue
		}
		program.CreatePackage(imported, nil, nil, true)
		createdPackages[imported] = true
	}
	program.Build()
	allFunctions := ssautil.AllFunctions(program)
	functionRoots := make([]*ssa.Function, 0, len(allFunctions))
	for function := range allFunctions {
		functionRoots = append(functionRoots, function)
	}
	var addAnonymousFunctions func(*ssa.Function)
	addAnonymousFunctions = func(function *ssa.Function) {
		if function == nil {
			return
		}
		for _, anonymous := range function.AnonFuncs {
			if allFunctions[anonymous] {
				continue
			}
			allFunctions[anonymous] = true
			addAnonymousFunctions(anonymous)
		}
	}
	for _, function := range functionRoots {
		addAnonymousFunctions(function)
	}
	for function := range allFunctions {
		if function == nil || function.Pkg == nil || (function.Synthetic != "" && !function.Pos().IsValid()) {
			continue
		}
		functionList = append(functionList, function)
	}
	sort.Slice(functionList, func(i, j int) bool {
		left, right := functionList[i], functionList[j]
		leftPos, rightPos := fset.Position(left.Pos()), fset.Position(right.Pos())
		if leftPos.Filename != rightPos.Filename {
			return leftPos.Filename < rightPos.Filename
		}
		if leftPos.Offset != rightPos.Offset {
			return leftPos.Offset < rightPos.Offset
		}
		return left.String() < right.String()
	})
	for _, function := range functionList {
		if object := function.Object(); object != nil {
			if id := ssaDeclaredFunctionID(analysis, object); id != "" {
				functionIDs[function] = id
			}
			continue
		}
		if function.Parent() == nil {
			continue
		}
		position := fset.Position(function.Pos())
		if !position.IsValid() {
			continue
		}
		path := relativePathForPosition(analysis, position.Filename)
		functionIDs[function] = fmt.Sprintf("%s#literal:%d:%s", path, position.Line, function.Name())
	}

	graph := vta.CallGraph(allFunctions, cha.CallGraph(program))
	// CHA's function enumeration does not include functions declared only as
	// function literals. Preserve their direct SSA edges explicitly.
	for _, function := range functionList {
		if function.Parent() == nil {
			continue
		}
		callerNode := graph.CreateNode(function)
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				site, ok := instruction.(ssa.CallInstruction)
				if !ok {
					continue
				}
				if target := site.Common().StaticCallee(); target != nil {
					callgraph.AddEdge(callerNode, site, graph.CreateNode(target))
				}
			}
		}
	}
	for caller, callerNode := range graph.Nodes {
		callerID := functionIDs[caller]
		if callerID == "" {
			continue
		}
		for _, edge := range callerNode.Out {
			if edge == nil || edge.Site == nil || edge.Callee == nil || edge.Callee.Func == nil {
				continue
			}
			target := edge.Callee.Func
			position := fset.Position(edge.Site.Pos())
			if !position.IsValid() {
				continue
			}
			item := Call{
				Caller:     callerID,
				Target:     ssaFunctionName(target, functionIDs),
				Kind:       ssaCallKind(edge.Site),
				Resolution: "exact",
				File:       relativePathForPosition(analysis, position.Filename),
				Line:       position.Line,
				Column:     position.Column,
			}
			common := edge.Site.Common()
			if common != nil && common.Method != nil {
				item.Kind = "interface"
				item.Resolution = "possible"
				if receiver := target.Signature.Recv(); receiver != nil {
					item.Target = types.TypeString(receiver.Type(), func(pkg *types.Package) string { return pkg.Path() }) + "." + common.Method.Name()
				} else {
					item.Target = functionName(target)
				}
			}
			if target.Pkg != nil && target.Pkg.Pkg != nil && !isAnalyzedPackage(analysis, target.Pkg.Pkg.Path()) {
				item.Resolution = "external"
			}
			calls = append(calls, item)
		}
	}
	return calls, diagnostics, "complete"
}

func ssaCallKind(site ssa.CallInstruction) string {
	switch site.(type) {
	case *ssa.Go:
		return "go"
	case *ssa.Defer:
		return "defer"
	default:
		return "direct"
	}
}

func ssaDeclaredFunctionID(analysis Analysis, object types.Object) string {
	function, ok := object.(*types.Func)
	if !ok || function.Pkg() == nil {
		return ""
	}
	for _, pkg := range analysis.Packages {
		if pkg.typesPackage != function.Pkg() || pkg.fileSet == nil {
			continue
		}
		position := pkg.fileSet.Position(function.Pos())
		filename := relativePathForPosition(analysis, position.Filename)
		for _, declaration := range pkg.Declarations {
			if declaration.File == filename && declaration.Line == position.Line &&
				declaration.Name == function.Name() && (declaration.Kind == "function" || declaration.Kind == "method") {
				return declaration.ID
			}
		}
	}
	return ""
}

func ssaFunctionName(function *ssa.Function, ids map[*ssa.Function]string) string {
	if id := ids[function]; id != "" {
		return id
	}
	if function == nil {
		return "unknown"
	}
	if object := function.Object(); object != nil {
		return qualifiedObjectName(object)
	}
	return functionName(function)
}

func functionName(function *ssa.Function) string {
	if function == nil {
		return "unknown"
	}
	if function.Pkg != nil && function.Pkg.Pkg != nil {
		return function.Pkg.Pkg.Path() + "." + function.Name()
	}
	return function.Name()
}

func relativePathForPosition(analysis Analysis, filename string) string {
	for _, pkg := range analysis.Packages {
		if path := pkg.sourcePaths[filename]; path != "" {
			return path
		}
	}
	return ""
}

func isAnalyzedPackage(analysis Analysis, importPath string) bool {
	for _, pkg := range analysis.Packages {
		if pkg.typesPackage != nil && pkg.typesPackage.Path() == importPath {
			return true
		}
	}
	return false
}

func mergeCalls(existing, added []Call) []Call {
	seen := make(map[string]bool, len(existing)+len(added))
	for _, call := range existing {
		seen[callKey(call)] = true
	}
	for _, call := range added {
		key := callKey(call)
		if seen[key] {
			continue
		}
		seen[key] = true
		existing = append(existing, call)
	}
	return existing
}

func callKey(call Call) string {
	return fmt.Sprintf("%s:%d:%d:%s:%s:%s", call.File, call.Line, call.Column, call.Caller, call.Target, call.Kind)
}

func discardResolvedUnknownCalls(calls []Call) []Call {
	resolved := make(map[string]bool)
	for _, call := range calls {
		if call.Resolution == "exact" || call.Resolution == "possible" || call.Resolution == "external" {
			resolved[callSiteKey(call)] = true
		}
	}
	filtered := calls[:0]
	for _, call := range calls {
		if call.Resolution == "unknown" && resolved[callSiteKey(call)] {
			continue
		}
		filtered = append(filtered, call)
	}
	return filtered
}

func callSiteKey(call Call) string {
	return fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Caller)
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
