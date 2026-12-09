package golang

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// CallGraph reports calls that have a statically known caller and source site.
// Dynamic and interface dispatch is retained as unresolved information.
type CallGraph struct {
	Calls        []Call
	Diagnostics  []Diagnostic
	Coverage     string
	ssaFunctions []ssaFunctionFlow
	dataFlow     DataFlowGraph
}

type Call struct {
	Caller                           string
	Target                           string
	Interface                        string
	Kind                             string
	Resolution                       string
	File                             string
	Line                             int
	Column                           int
	Destination                      string
	DestinationResolution            string
	RequestMethod                    string
	RequestPath                      string
	RequestTimeoutNanos              int64
	RequestTimeoutResolution         string
	DatabaseTimeoutNanos             int64
	DatabaseTimeoutResolution        string
	CancellationResolution           string
	RetryCallback                    string
	RetryCallbackResolution          string
	RetryLimitResolution             string
	RetryLoopResolution              string
	ErrorHandlingResolution          string
	CircuitBreakerCallback           string
	CircuitBreakerCallbackResolution string
	RequestScheme                    string
	RequestSchemeResolution          string
	RequestResolution                string
	RouteMethod                      string
	RoutePath                        string
	RouteHandler                     string
	RouteResolution                  string
	RouteHandlerResolution           string
	DurationNanos                    int64
	DurationResolution               string
	ResponseStatus                   int64
	ResponseResolution               string
	ResponseBodyResolution           string
	RequestSchema                    map[string]any
	RequestSchemaResolution          string
	ResponseSchema                   map[string]any
	ResponseSchemaResolution         string
	SSAOperationID                   string
	SSAReceiverValueID               string
	SSAReceiverType                  string
	SemanticTarget                   string
	StringArgument                   string
	DatabaseQueryValueID             string
}

type requestTimeout struct {
	durationNanos int64
	resolution    string
}

type httpRequestMetadata struct {
	method                string
	path                  string
	requestResolution     string
	destination           string
	destinationResolution string
	scheme                string
	schemeResolution      string
	timeout               requestTimeout
	cancellation          string
}

type ssaFunctionFlow struct {
	ID     string
	Blocks []ssaBlockFlow
}

type ssaBlockFlow struct {
	Index        int
	Branch       bool
	Condition    string
	Successors   []int
	Instructions []ssaInstructionFlow
}

type ssaInstructionFlow struct {
	BlockIndex int
	Index      int
	Kind       string
	Target     string
	Condition  string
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
				retryLoops := retryLoopResolutions(function.Body, pkg)
				errorHandling := errorHandlingResolutions(function.Body, pkg)
				timedOutContexts := make(map[types.Object]requestTimeout)
				cancellationContexts := make(map[types.Object]string)
				contextCancelFunctions := make(map[types.Object]bool)
				requestTimeouts := make(map[types.Object]requestTimeout)
				requestMetadata := make(map[types.Object]httpRequestMetadata)
				for _, parameter := range function.Type.Params.List {
					if !isContextType(pkg.typeInfo.TypeOf(parameter.Type)) {
						continue
					}
					for _, name := range parameter.Names {
						if object := objectForIdentifier(pkg.typeInfo, name); object != nil {
							cancellationContexts[object] = "exact"
						}
					}
				}
				ast.Inspect(function.Body, func(node ast.Node) bool {
					switch statement := node.(type) {
					case *ast.AssignStmt:
						for index, right := range statement.Rhs {
							if index >= len(statement.Lhs) {
								continue
							}
							call, ok := right.(*ast.CallExpr)
							if !ok || index >= len(statement.Lhs) {
								continue
							}
							target := calledFunctionName(pkg.typeInfo, call.Fun)
							packagePath, symbol := splitQualifiedTarget(target)
							left := objectForIdentifier(pkg.typeInfo, statement.Lhs[index])
							if left == nil {
								continue
							}
							if packagePath == "context" && (symbol == "WithTimeout" || symbol == "WithTimeoutCause") {
								duration, resolution := resolveContextTimeout(pkg.typeInfo, call, target)
								timedOutContexts[left] = requestTimeout{durationNanos: duration, resolution: resolution}
								if index+1 < len(statement.Lhs) {
									if cancel := objectForIdentifier(pkg.typeInfo, statement.Lhs[index+1]); cancel != nil {
										contextCancelFunctions[cancel] = true
									}
								}
							}
							if packagePath == "context" && isContextDerivation(symbol) && len(call.Args) > 0 {
								cancellationContexts[left] = cancellationForExpression(pkg.typeInfo, call.Args[0], cancellationContexts)
							}
							if strings.HasPrefix(packagePath, "net/http") && symbol == "NewRequestWithContext" && len(call.Args) > 0 {
								requestTimeouts[left] = contextTimeoutForExpression(pkg.typeInfo, call.Args[0], timedOutContexts)
								requestMetadata[left] = newHTTPRequestMetadata(pkg.typeInfo, call, target, requestTimeouts[left])
								request := requestMetadata[left]
								request.cancellation = cancellationForExpression(pkg.typeInfo, call.Args[0], cancellationContexts)
								requestMetadata[left] = request
							}
							if strings.HasPrefix(packagePath, "net/http") && symbol == "NewRequest" {
								requestTimeouts[left] = requestTimeout{resolution: "unknown"}
								requestMetadata[left] = newHTTPRequestMetadata(pkg.typeInfo, call, target, requestTimeouts[left])
								request := requestMetadata[left]
								request.cancellation = "absent"
								requestMetadata[left] = request
							}
						}
					case *ast.ValueSpec:
						for index, right := range statement.Values {
							call, ok := right.(*ast.CallExpr)
							if !ok || index >= len(statement.Names) {
								continue
							}
							name := statement.Names[index]
							left := objectForIdentifier(pkg.typeInfo, name)
							if left == nil {
								continue
							}
							target := calledFunctionName(pkg.typeInfo, call.Fun)
							packagePath, symbol := splitQualifiedTarget(target)
							if packagePath == "context" && (symbol == "WithTimeout" || symbol == "WithTimeoutCause") {
								duration, resolution := resolveContextTimeout(pkg.typeInfo, call, target)
								timedOutContexts[left] = requestTimeout{durationNanos: duration, resolution: resolution}
								if index+1 < len(statement.Names) {
									if cancel := objectForIdentifier(pkg.typeInfo, statement.Names[index+1]); cancel != nil {
										contextCancelFunctions[cancel] = true
									}
								}
							}
							if packagePath == "context" && isContextDerivation(symbol) && len(call.Args) > 0 {
								cancellationContexts[left] = cancellationForExpression(pkg.typeInfo, call.Args[0], cancellationContexts)
							}
							if strings.HasPrefix(packagePath, "net/http") && symbol == "NewRequestWithContext" && len(call.Args) > 0 {
								requestTimeouts[left] = contextTimeoutForExpression(pkg.typeInfo, call.Args[0], timedOutContexts)
								requestMetadata[left] = newHTTPRequestMetadata(pkg.typeInfo, call, target, requestTimeouts[left])
								request := requestMetadata[left]
								request.cancellation = cancellationForExpression(pkg.typeInfo, call.Args[0], cancellationContexts)
								requestMetadata[left] = request
							}
							if strings.HasPrefix(packagePath, "net/http") && symbol == "NewRequest" {
								requestTimeouts[left] = requestTimeout{resolution: "unknown"}
								requestMetadata[left] = newHTTPRequestMetadata(pkg.typeInfo, call, target, requestTimeouts[left])
								request := requestMetadata[left]
								request.cancellation = "absent"
								requestMetadata[left] = request
							}
						}
					}
					return true
				})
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
					item.RetryLoopResolution = retryLoops[call]
					item.ErrorHandlingResolution = errorHandling[call]
					if len(call.Args) > 0 {
						item.StringArgument = constantStringArgument(pkg.typeInfo, call.Args[0])
					}
					if kind := asyncKinds[call]; kind != "" {
						item.Kind = kind
					}
					object := calledObject(pkg.typeInfo, call.Fun)
					if function, ok := object.(*types.Func); ok {
						item.SemanticTarget = qualifiedObjectName(function)
					}
					if _, ok := object.(*types.Builtin); ok {
						if builtin, ok := object.(*types.Builtin); ok && builtin.Name() == "panic" {
							item.Target = "builtin.panic"
							item.SemanticTarget = item.Target
							item.Resolution = "external"
							result.Calls = append(result.Calls, item)
						}
						return true
					}
					if object == nil {
						item.Kind, item.Resolution = "dynamic", "unknown"
						result.Coverage = "partial"
					} else if selection, ok := call.Fun.(*ast.SelectorExpr); ok && isInterfaceSelection(pkg.typeInfo, selection) {
						item.Kind, item.Resolution = "interface", "possible"
						item.Target = qualifiedObjectName(object)
						item.Interface = interfaceName(pkg.typeInfo.Selections[selection].Recv())
						result.Coverage = "partial"
					} else if variable, ok := object.(*types.Var); ok && contextCancelFunctions[variable] {
						item.Target, item.Resolution = "context.CancelFunc", "external"
					} else if target := functionIDs[object]; target != "" {
						item.Target, item.Resolution = target, "exact"
					} else if function, ok := object.(*types.Func); ok {
						item.Target, item.Resolution = qualifiedObjectName(function), "external"
					} else {
						item.Kind, item.Resolution = "dynamic", "unknown"
						result.Coverage = "partial"
					}
					if item.Resolution == "external" {
						item.Destination, item.DestinationResolution = resolveNetworkDestination(pkg.typeInfo, call, item.Target)
						item.RequestMethod, item.RequestPath, item.RequestResolution = resolveHTTPClientRequest(pkg.typeInfo, call, item.Target)
						item.RequestScheme, item.RequestSchemeResolution = resolveHTTPScheme(pkg.typeInfo, call, item.Target)
						item.RouteMethod, item.RoutePath, item.RouteHandler, item.RouteResolution, item.RouteHandlerResolution = resolveHTTPRoute(pkg.typeInfo, call, item.Target, functionIDs, pkg)
						item.DurationNanos, item.DurationResolution = resolveContextTimeout(pkg.typeInfo, call, item.Target)
					}
					if strings.HasPrefix(item.Target, "net/http") {
						_, symbol := splitQualifiedTarget(item.Target)
						if symbol == "Do" && len(call.Args) > 0 {
							if object := objectForIdentifier(pkg.typeInfo, call.Args[0]); object != nil {
								if request, ok := requestMetadata[object]; ok {
									item.RequestMethod = request.method
									item.RequestPath = request.path
									item.RequestResolution = request.requestResolution
									item.Destination = request.destination
									item.DestinationResolution = request.destinationResolution
									item.RequestScheme = request.scheme
									item.RequestSchemeResolution = request.schemeResolution
									item.RequestTimeoutNanos = request.timeout.durationNanos
									item.RequestTimeoutResolution = request.timeout.resolution
									item.CancellationResolution = request.cancellation
								}
							}
						}
					}
					retryTarget := item.Target
					if item.SemanticTarget != "" {
						retryTarget = item.SemanticTarget
					}
					item.RetryCallback, item.RetryCallbackResolution = resolveRetryCallback(pkg.typeInfo, call, retryTarget, functionIDs, pkg)
					item.RetryLimitResolution = resolveRetryLimit(pkg.typeInfo, call, retryTarget)
					item.CircuitBreakerCallback, item.CircuitBreakerCallbackResolution = resolveCircuitBreakerCallback(pkg.typeInfo, call, retryTarget, functionIDs, pkg)
					if timeout := resolveHTTPTimeout(pkg.typeInfo, call, item.Target, timedOutContexts, requestTimeouts); timeout.resolution != "" {
						item.RequestTimeoutNanos = timeout.durationNanos
						item.RequestTimeoutResolution = timeout.resolution
					}
					if timeout := resolveDatabaseTimeout(pkg.typeInfo, call, item.Target, timedOutContexts); timeout.resolution != "" {
						item.DatabaseTimeoutNanos = timeout.durationNanos
						item.DatabaseTimeoutResolution = timeout.resolution
					}
					if cancellation := resolveCancellation(pkg.typeInfo, call, item.Target, cancellationContexts, requestMetadata); cancellation != "" {
						item.CancellationResolution = cancellation
					}
					if item.Target != "" {
						item.ResponseStatus, item.ResponseResolution = resolveHTTPResponseStatus(pkg.typeInfo, call, item.Target)
					}
					item.ResponseBodyResolution = resolveHTTPResponseBody(pkg.typeInfo, call)
					item.RequestSchema, item.RequestSchemaResolution = resolveHTTPJSONSchema(pkg.typeInfo, call, false)
					item.ResponseSchema, item.ResponseSchemaResolution = resolveHTTPJSONSchema(pkg.typeInfo, call, true)
					if item.ResponseSchemaResolution == "exact" {
						item.ResponseBodyResolution = "exact"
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
	ssaCalls, diagnostics, coverage, ssaFunctions, dataFlow := buildSSAEdges(analysis)
	result.Calls = mergeCalls(result.Calls, ssaCalls)
	attachMissingSSAOperationIDs(result.Calls, ssaFunctions)
	result.ssaFunctions = ssaFunctions
	result.dataFlow = dataFlow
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

func resolveRetryCallback(info *types.Info, call *ast.CallExpr, target string, functionIDs map[types.Object]string, pkg Package) (string, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	callbackIndex := 0
	known := (packagePath == "github.com/avast/retry-go" || strings.HasPrefix(packagePath, "github.com/avast/retry-go/")) && (symbol == "Do" || symbol == "DoWithData")
	switch packagePath {
	case "github.com/cenkalti/backoff", "github.com/cenkalti/backoff/v4":
		known = symbol == "Retry" || symbol == "RetryNotify"
	case "github.com/cenkalti/backoff/v5":
		known = symbol == "Retry"
		callbackIndex = 1
	}
	if !known {
		return "", ""
	}
	if len(call.Args) <= callbackIndex {
		return "", "unknown"
	}
	handler := call.Args[callbackIndex]
	for {
		parenthesized, ok := handler.(*ast.ParenExpr)
		if !ok {
			break
		}
		handler = parenthesized.X
	}
	if literal, ok := handler.(*ast.FuncLit); ok {
		position := pkg.fileSet.Position(literal.Pos())
		if position.IsValid() {
			return fmt.Sprintf("%s#literal:%d:%d", relativePathFromPackage(pkg, position.Filename), position.Line, position.Column), "exact"
		}
	}
	if identifier, ok := handler.(*ast.Ident); ok {
		if function, ok := info.Uses[identifier].(*types.Func); ok {
			if id := functionIDs[function]; id != "" {
				return id, "exact"
			}
			return qualifiedObjectName(function), "exact"
		}
	}
	return "", "unknown"
}

func resolveRetryLimit(info *types.Info, call *ast.CallExpr, target string) string {
	packagePath, symbol := splitQualifiedTarget(target)
	if (packagePath != "github.com/avast/retry-go" && !strings.HasPrefix(packagePath, "github.com/avast/retry-go/")) || (symbol != "Do" && symbol != "DoWithData") {
		if strings.HasPrefix(packagePath, "github.com/cenkalti/backoff") {
			return "unknown"
		}
		return ""
	}
	for _, argument := range call.Args[1:] {
		option, ok := argument.(*ast.CallExpr)
		if !ok {
			continue
		}
		selector, ok := option.Fun.(*ast.SelectorExpr)
		if !ok || info == nil {
			continue
		}
		function, _ := info.Uses[selector.Sel].(*types.Func)
		if function == nil || function.Pkg() == nil || !strings.HasPrefix(function.Pkg().Path(), "github.com/avast/retry-go") {
			continue
		}
		switch function.Name() {
		case "UntilSucceeded":
			return "unbounded"
		case "Attempts":
			if len(option.Args) != 1 {
				return "unknown"
			}
			if info.Types == nil {
				return "unknown"
			}
			value := info.Types[option.Args[0]].Value
			if value == nil || value.Kind() != constant.Int {
				return "unknown"
			}
			attempts, ok := constant.Uint64Val(value)
			if !ok {
				return "unknown"
			}
			if attempts == 0 {
				return "unbounded"
			}
			return "bounded"
		}
	}
	return "bounded"
}

func retryLoopResolutions(function *ast.BlockStmt, pkg Package) map[*ast.CallExpr]string {
	resolutions := make(map[*ast.CallExpr]string)
	if function == nil || pkg.typeInfo == nil {
		return resolutions
	}
	var loops []*ast.ForStmt
	ast.Inspect(function, func(node ast.Node) bool {
		if node != function {
			if _, ok := node.(*ast.FuncLit); ok {
				return false
			}
		}
		if loop, ok := node.(*ast.ForStmt); ok {
			loops = append(loops, loop)
		}
		return true
	})
	loopSizes := make(map[*ast.CallExpr]int)
	for _, loop := range loops {
		if !hasRetryErrorBranch(loop.Body) {
			continue
		}
		resolution := "unknown"
		if hasFiniteForClause(loop) || hasFiniteRetryGuard(loop.Body) {
			resolution = "bounded"
		} else if loop.Cond == nil {
			resolution = "unbounded"
		}
		ast.Inspect(loop.Body, func(node ast.Node) bool {
			if node != loop.Body {
				if _, ok := node.(*ast.FuncLit); ok {
					return false
				}
			}
			call, ok := node.(*ast.CallExpr)
			if !ok || !callReturnsError(pkg.typeInfo, call) {
				return true
			}
			size := int(loop.End() - loop.Pos())
			if previous := loopSizes[call]; previous == 0 || size < previous {
				loopSizes[call] = size
				resolutions[call] = resolution
			}
			return true
		})
	}
	return resolutions
}

func callReturnsError(info *types.Info, call *ast.CallExpr) bool {
	if info == nil || call == nil {
		return false
	}
	result := info.Types[call].Type
	if result == nil {
		return false
	}
	errorType := types.Universe.Lookup("error").Type()
	if tuple, ok := result.(*types.Tuple); ok {
		for index := 0; index < tuple.Len(); index++ {
			if types.AssignableTo(tuple.At(index).Type(), errorType) {
				return true
			}
		}
		return false
	}
	return types.AssignableTo(result, errorType)
}

func errorHandlingResolutions(function *ast.BlockStmt, pkg Package) map[*ast.CallExpr]string {
	resolutions := make(map[*ast.CallExpr]string)
	if function == nil || pkg.typeInfo == nil {
		return resolutions
	}
	parents := make(map[ast.Node]ast.Node)
	var stack []ast.Node
	ast.Inspect(function, func(node ast.Node) bool {
		if node == nil {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			return false
		}
		if len(stack) > 0 {
			parents[node] = stack[len(stack)-1]
		}
		stack = append(stack, node)
		return true
	})
	ast.Inspect(function, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || !callReturnsError(pkg.typeInfo, call) {
			return true
		}
		switch parent := parents[call].(type) {
		case *ast.ExprStmt:
			resolutions[call] = "ignored"
		case *ast.ReturnStmt:
			resolutions[call] = "propagated"
		case *ast.AssignStmt:
			resolutions[call] = assignedErrorHandling(pkg.typeInfo, function, call, parent, parents)
		default:
			resolutions[call] = "unknown"
		}
		return true
	})
	return resolutions
}

func assignedErrorHandling(info *types.Info, function *ast.BlockStmt, call *ast.CallExpr, assignment *ast.AssignStmt, parents map[ast.Node]ast.Node) string {
	callIndex := -1
	for index, right := range assignment.Rhs {
		if right == call {
			callIndex = index
			break
		}
	}
	if callIndex < 0 {
		return "unknown"
	}
	resultType := info.Types[call].Type
	errorIndex := 0
	if tuple, ok := resultType.(*types.Tuple); ok {
		errorIndex = -1
		for index := 0; index < tuple.Len(); index++ {
			if types.AssignableTo(tuple.At(index).Type(), types.Universe.Lookup("error").Type()) {
				errorIndex = index
				break
			}
		}
	}
	if errorIndex < 0 {
		return "unknown"
	}
	leftIndex := callIndex + errorIndex
	if len(assignment.Rhs) == 1 && len(assignment.Lhs) > 1 {
		leftIndex = errorIndex
	}
	if leftIndex >= len(assignment.Lhs) {
		return "unknown"
	}
	identifier, ok := assignment.Lhs[leftIndex].(*ast.Ident)
	if !ok {
		return "unknown"
	}
	if identifier.Name == "_" {
		return "ignored"
	}
	object := info.Defs[identifier]
	if object == nil {
		object = info.Uses[identifier]
	}
	if object == nil {
		return "unknown"
	}
	used := false
	ast.Inspect(function, func(node ast.Node) bool {
		usage, ok := node.(*ast.Ident)
		if ok && info.Uses[usage] == object {
			if discard, ok := parents[usage].(*ast.AssignStmt); ok {
				for _, left := range discard.Lhs {
					if identifier, ok := left.(*ast.Ident); ok && identifier.Name == "_" {
						return true
					}
				}
			}
			used = true
			return false
		}
		return !used
	})
	if !used {
		return "ignored"
	}
	return "handled"
}

func hasRetryErrorBranch(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		statement, ok := node.(*ast.IfStmt)
		if !ok || !conditionUsesError(statement.Cond) {
			return true
		}
		if containsContinue(statement.Body) || isNilSuccessCondition(statement.Cond) && (containsReturn(statement.Body) || containsBreak(statement.Body)) {
			found = true
			return false
		}
		if statement.Else != nil && containsContinue(statement.Else) {
			found = true
			return false
		}
		return true
	})
	return found
}

func conditionUsesError(expression ast.Expr) bool {
	found := false
	ast.Inspect(expression, func(node ast.Node) bool {
		identifier, ok := node.(*ast.Ident)
		if ok && (identifier.Name == "err" || identifier.Name == "error") {
			found = true
			return false
		}
		return !found
	})
	return found
}

func isNilSuccessCondition(expression ast.Expr) bool {
	binary, ok := expression.(*ast.BinaryExpr)
	if !ok || binary.Op != token.EQL {
		return false
	}
	left, leftOK := binary.X.(*ast.Ident)
	right, rightOK := binary.Y.(*ast.Ident)
	return leftOK && (left.Name == "err" || left.Name == "error") && rightOK && right.Name == "nil" ||
		rightOK && (right.Name == "err" || right.Name == "error") && leftOK && left.Name == "nil"
}

func hasFiniteForClause(loop *ast.ForStmt) bool {
	if loop == nil || loop.Init == nil || loop.Cond == nil || loop.Post == nil {
		return false
	}
	assignment, ok := loop.Init.(*ast.AssignStmt)
	if !ok || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
		return false
	}
	index, ok := assignment.Lhs[0].(*ast.Ident)
	if !ok {
		return false
	}
	initial, ok := assignment.Rhs[0].(*ast.BasicLit)
	if !ok || initial.Kind != token.INT {
		return false
	}
	condition, ok := loop.Cond.(*ast.BinaryExpr)
	if !ok || condition.Op != token.LSS && condition.Op != token.LEQ {
		return false
	}
	conditionIndex, ok := condition.X.(*ast.Ident)
	if !ok || conditionIndex.Name != index.Name {
		return false
	}
	limit, ok := condition.Y.(*ast.BasicLit)
	if !ok || limit.Kind != token.INT {
		return false
	}
	switch post := loop.Post.(type) {
	case *ast.IncDecStmt:
		postIndex, ok := post.X.(*ast.Ident)
		return ok && post.Tok == token.INC && postIndex.Name == index.Name
	case *ast.AssignStmt:
		if len(post.Lhs) == 1 && len(post.Rhs) == 1 {
			left, leftOK := post.Lhs[0].(*ast.Ident)
			right, rightOK := post.Rhs[0].(*ast.BinaryExpr)
			if leftOK && rightOK && left.Name == index.Name && right.Op == token.ADD {
				rightIndex, indexOK := right.X.(*ast.Ident)
				step, stepOK := right.Y.(*ast.BasicLit)
				return indexOK && stepOK && step.Kind == token.INT && rightIndex.Name == index.Name
			}
		}
	}
	return false
}

func hasFiniteRetryGuard(body *ast.BlockStmt) bool {
	finite := false
	ast.Inspect(body, func(node ast.Node) bool {
		statement, ok := node.(*ast.IfStmt)
		if !ok || !containsBreak(statement.Body) && !containsReturn(statement.Body) {
			return true
		}
		var counterName string
		var hasLiteral bool
		ast.Inspect(statement.Cond, func(conditionNode ast.Node) bool {
			switch value := conditionNode.(type) {
			case *ast.Ident:
				if strings.Contains(strings.ToLower(value.Name), "attempt") || strings.Contains(strings.ToLower(value.Name), "retry") {
					counterName = value.Name
				}
			case *ast.BasicLit:
				if value.Kind == token.INT {
					hasLiteral = true
				}
			}
			return true
		})
		if counterName != "" && hasLiteral && loopCounterIsUpdated(body, counterName) {
			finite = true
			return false
		}
		return true
	})
	return finite
}

func loopCounterIsUpdated(body *ast.BlockStmt, counter string) bool {
	updated := false
	ast.Inspect(body, func(node ast.Node) bool {
		switch statement := node.(type) {
		case *ast.IncDecStmt:
			identifier, ok := statement.X.(*ast.Ident)
			if ok && identifier.Name == counter && (statement.Tok == token.INC || statement.Tok == token.DEC) {
				updated = true
			}
		case *ast.AssignStmt:
			if len(statement.Lhs) == 1 {
				identifier, ok := statement.Lhs[0].(*ast.Ident)
				if ok && identifier.Name == counter && (statement.Tok == token.ADD_ASSIGN || statement.Tok == token.SUB_ASSIGN) {
					updated = true
				}
			}
		}
		return !updated
	})
	return updated
}

func containsContinue(node ast.Node) bool {
	return containsBranch(node, token.CONTINUE)
}

func containsBreak(node ast.Node) bool {
	return containsBranch(node, token.BREAK)
}

func containsBranch(node ast.Node, keyword token.Token) bool {
	found := false
	ast.Inspect(node, func(current ast.Node) bool {
		branch, ok := current.(*ast.BranchStmt)
		if ok && branch.Tok == keyword {
			found = true
			return false
		}
		return !found
	})
	return found
}

func containsReturn(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(current ast.Node) bool {
		if _, ok := current.(*ast.ReturnStmt); ok {
			found = true
			return false
		}
		return !found
	})
	return found
}

func resolveCircuitBreakerCallback(info *types.Info, call *ast.CallExpr, target string, functionIDs map[types.Object]string, pkg Package) (string, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	if (packagePath != "github.com/sony/gobreaker" && !strings.HasPrefix(packagePath, "github.com/sony/gobreaker/")) || symbol != "Execute" {
		return "", ""
	}
	if len(call.Args) == 0 {
		return "", "unknown"
	}
	handler := call.Args[0]
	for {
		parenthesized, ok := handler.(*ast.ParenExpr)
		if !ok {
			break
		}
		handler = parenthesized.X
	}
	if literal, ok := handler.(*ast.FuncLit); ok {
		position := pkg.fileSet.Position(literal.Pos())
		if position.IsValid() {
			return fmt.Sprintf("%s#literal:%d:%d", relativePathFromPackage(pkg, position.Filename), position.Line, position.Column), "exact"
		}
	}
	if identifier, ok := handler.(*ast.Ident); ok {
		if function, ok := info.Uses[identifier].(*types.Func); ok {
			if id := functionIDs[function]; id != "" {
				return id, "exact"
			}
			return qualifiedObjectName(function), "exact"
		}
	}
	return "", "unknown"
}

func resolveHTTPRoute(info *types.Info, call *ast.CallExpr, target string, functionIDs map[types.Object]string, pkg Package) (string, string, string, string, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	if strings.HasPrefix(packagePath, "net/http.") {
		packagePath = "net/http"
	}
	if packagePath != "net/http" || (symbol != "Handle" && symbol != "HandleFunc") || len(call.Args) < 2 {
		return "", "", "", "", ""
	}
	pattern := constantStringArgument(info, call.Args[0])
	if pattern == "" {
		return "", "", "", "unknown", "unknown"
	}
	method, route := "ANY", pattern
	if space := strings.IndexByte(pattern, ' '); space > 0 {
		candidate := pattern[:space]
		if isHTTPMethod(candidate) {
			method, route = candidate, strings.TrimSpace(pattern[space+1:])
		}
	}
	if route == "" {
		return "", "", "", "unknown", "unknown"
	}
	handler := call.Args[1]
	if conversion, ok := handler.(*ast.CallExpr); ok && len(conversion.Args) == 1 {
		if funType, ok := info.Types[conversion.Fun]; ok && funType.IsType() {
			handler = conversion.Args[0]
		}
	}
	if identifier, ok := handler.(*ast.Ident); ok {
		if object, ok := info.Uses[identifier].(*types.Func); ok {
			if id := functionIDs[object]; id != "" {
				return method, route, id, "exact", "exact"
			}
			return method, route, qualifiedObjectName(object), "exact", "external"
		}
	}
	if literal, ok := handler.(*ast.FuncLit); ok {
		position := pkg.fileSet.Position(literal.Pos())
		if position.IsValid() {
			return method, route, fmt.Sprintf("%s#literal:%d:%d", relativePathFromPackage(pkg, position.Filename), position.Line, position.Column), "exact", "exact"
		}
	}
	return method, route, "", "exact", "unknown"
}

func constantStringArgument(info *types.Info, expression ast.Expr) string {
	value, ok := info.Types[expression]
	if !ok || value.Value == nil || value.Value.Kind() != constant.String {
		return ""
	}
	return constant.StringVal(value.Value)
}

func isHTTPMethod(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", character) {
			continue
		}
		return false
	}
	return true
}

func resolveNetworkDestination(info *types.Info, call *ast.CallExpr, target string) (string, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	if strings.HasPrefix(packagePath, "net/http.") {
		packagePath = "net/http"
	}
	argumentIndex := -1
	switch packagePath {
	case "net/http":
		switch symbol {
		case "Get", "Head", "Post", "PostForm":
			argumentIndex = 0
		case "NewRequest":
			argumentIndex = 1
		case "NewRequestWithContext":
			argumentIndex = 2
		}
	case "net":
		switch {
		case strings.HasPrefix(symbol, "Dial"):
			argumentIndex = 1
		case strings.HasPrefix(symbol, "Listen"):
			argumentIndex = 1
		}
	}
	if argumentIndex < 0 || argumentIndex >= len(call.Args) {
		return "", "unknown"
	}
	value := ""
	if typed, ok := info.Types[call.Args[argumentIndex]]; ok && typed.Value != nil && typed.Value.Kind() == constant.String {
		value = constant.StringVal(typed.Value)
	}
	if value == "" {
		return "", "unknown"
	}
	host := networkHost(value)
	if host == "" {
		return "", "unknown"
	}
	return host, "exact"
}

func resolveHTTPScheme(info *types.Info, call *ast.CallExpr, target string) (string, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	if packagePath != "net/http" && !strings.HasPrefix(packagePath, "net/http.") {
		return "", ""
	}
	urlIndex := -1
	switch symbol {
	case "Get", "Head", "Post", "PostForm":
		urlIndex = 0
	case "NewRequest":
		urlIndex = 1
	case "NewRequestWithContext":
		urlIndex = 2
	case "Do":
		return "", "unknown"
	default:
		return "", ""
	}
	if urlIndex < 0 || urlIndex >= len(call.Args) {
		return "", "unknown"
	}
	value := constantStringArgument(info, call.Args[urlIndex])
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", "unknown"
	}
	return parsed.Scheme, "exact"
}
func resolveHTTPClientRequest(info *types.Info, call *ast.CallExpr, target string) (string, string, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	if packagePath != "net/http" && !strings.HasPrefix(packagePath, "net/http.") {
		return "", "", ""
	}
	method, methodIndex, urlIndex := "", -1, -1
	switch symbol {
	case "Get":
		method, urlIndex = "GET", 0
	case "Head":
		method, urlIndex = "HEAD", 0
	case "Post", "PostForm":
		method, urlIndex = "POST", 0
	case "NewRequest":
		methodIndex, urlIndex = 0, 1
	case "NewRequestWithContext":
		methodIndex, urlIndex = 1, 2
	case "Do":
		return "", "", "unknown"
	default:
		return "", "", ""
	}
	if urlIndex >= len(call.Args) {
		return method, "", "unknown"
	}
	if methodIndex >= 0 {
		if methodIndex >= len(call.Args) {
			return "", "", "unknown"
		}
		method = constantStringArgument(info, call.Args[methodIndex])
	}
	if !isHTTPMethod(method) {
		return "", "", "unknown"
	}
	value := constantStringArgument(info, call.Args[urlIndex])
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return method, "", "unknown"
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	return method, path, "exact"
}

func resolveContextTimeout(info *types.Info, call *ast.CallExpr, target string) (int64, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	if packagePath != "context" || (symbol != "WithTimeout" && symbol != "WithTimeoutCause") {
		return 0, ""
	}
	if len(call.Args) < 2 {
		return 0, "unknown"
	}
	value, ok := info.Types[call.Args[1]]
	if !ok || value.Value == nil || value.Value.Kind() != constant.Int {
		return 0, "unknown"
	}
	nanos, ok := constant.Int64Val(value.Value)
	if !ok {
		return 0, "unknown"
	}
	return nanos, "exact"
}

func resolveHTTPResponseBody(info *types.Info, call *ast.CallExpr) string {
	if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
		if selection := info.Selections[selector]; selection != nil &&
			selection.Obj().Name() == "Write" && isHTTPResponseWriterType(selection.Recv()) {
			return "exact"
		}
	}
	object := calledObject(info, call.Fun)
	function, ok := object.(*types.Func)
	if !ok || function.Pkg() == nil {
		return ""
	}
	switch function.Pkg().Path() {
	case "net/http":
		if function.Name() == "Error" {
			return "exact"
		}
	case "io":
		if function.Name() == "WriteString" && len(call.Args) > 0 && isHTTPResponseWriterType(info.TypeOf(call.Args[0])) {
			return "exact"
		}
	case "fmt":
		if (function.Name() == "Fprint" || function.Name() == "Fprintf" || function.Name() == "Fprintln") &&
			len(call.Args) > 0 && isHTTPResponseWriterType(info.TypeOf(call.Args[0])) {
			return "exact"
		}
	case "encoding/json":
		if function.Name() == "Encode" {
			// Encoder may wrap an HTTP response writer, but that association is
			// not proven for every alias path.
			return "possible"
		}
	}
	return ""
}

func isHTTPResponseWriterType(value types.Type) bool {
	if value == nil {
		return false
	}
	value = types.Unalias(value)
	named, ok := value.(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" && named.Obj().Name() == "ResponseWriter"
}

func resolveHTTPJSONSchema(info *types.Info, call *ast.CallExpr, response bool) (map[string]any, string) {
	function, ok := calledObject(info, call.Fun).(*types.Func)
	if !ok || function.Pkg() == nil || function.Pkg().Path() != "encoding/json" || len(call.Args) == 0 {
		return nil, ""
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, ""
	}
	wrapper, ok := selector.X.(*ast.CallExpr)
	if !ok {
		return nil, ""
	}
	wrapperFunction, ok := calledObject(info, wrapper.Fun).(*types.Func)
	if !ok || wrapperFunction.Pkg() == nil || wrapperFunction.Pkg().Path() != "encoding/json" {
		return nil, ""
	}
	switch function.Name() {
	case "Encode":
		if !response || wrapperFunction.Name() != "NewEncoder" || len(wrapper.Args) != 1 || !isHTTPResponseWriterType(info.TypeOf(wrapper.Args[0])) {
			return nil, ""
		}
	case "Decode":
		if response || wrapperFunction.Name() != "NewDecoder" || len(wrapper.Args) != 1 || !isHTTPRequestBody(info, wrapper.Args[0]) {
			return nil, ""
		}
	default:
		return nil, ""
	}
	schema, ok := goJSONSchema(info.TypeOf(call.Args[0]), response, map[types.Type]bool{}, 0)
	if !ok {
		return nil, "unsupported"
	}
	return schema, "exact"
}

func isHTTPRequestBody(info *types.Info, expression ast.Expr) bool {
	selector, ok := expression.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Body" {
		return false
	}
	valueType := types.Unalias(info.TypeOf(selector.X))
	if pointer, ok := valueType.(*types.Pointer); ok {
		valueType = types.Unalias(pointer.Elem())
	}
	named, ok := valueType.(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" && named.Obj().Name() == "Request"
}

func goJSONSchema(valueType types.Type, response bool, visiting map[types.Type]bool, depth int) (map[string]any, bool) {
	if valueType == nil || depth > 16 {
		return nil, false
	}
	valueType = types.Unalias(valueType)
	if pointer, ok := valueType.(*types.Pointer); ok {
		return goJSONSchema(pointer.Elem(), response, visiting, depth+1)
	}
	if visiting[valueType] {
		return nil, false
	}
	visiting[valueType] = true
	defer delete(visiting, valueType)

	switch valueType := valueType.(type) {
	case *types.Basic:
		switch valueType.Kind() {
		case types.Bool, types.UntypedBool:
			return map[string]any{"type": "boolean"}, true
		case types.String, types.UntypedString:
			return map[string]any{"type": "string"}, true
		case types.Int, types.Int8, types.Int16, types.Int32, types.Int64, types.Uint, types.Uint8, types.Uint16, types.Uint32, types.Uint64, types.Uintptr, types.UntypedInt:
			return map[string]any{"type": "integer"}, true
		case types.Float32, types.Float64, types.UntypedFloat:
			return map[string]any{"type": "number"}, true
		default:
			return nil, false
		}
	case *types.Array:
		item, ok := goJSONSchema(valueType.Elem(), response, visiting, depth+1)
		return map[string]any{"type": "array", "items": item}, ok
	case *types.Slice:
		if basic, ok := types.Unalias(valueType.Elem()).Underlying().(*types.Basic); ok && basic.Kind() == types.Uint8 {
			return map[string]any{"type": "string", "format": "byte"}, true
		}
		item, ok := goJSONSchema(valueType.Elem(), response, visiting, depth+1)
		return map[string]any{"type": "array", "items": item}, ok
	case *types.Map:
		key, ok := types.Unalias(valueType.Key()).Underlying().(*types.Basic)
		if !ok || key.Kind() != types.String {
			return nil, false
		}
		additional, ok := goJSONSchema(valueType.Elem(), response, visiting, depth+1)
		return map[string]any{"type": "object", "additionalProperties": additional}, ok
	case *types.Named:
		return goJSONSchema(valueType.Underlying(), response, visiting, depth+1)
	case *types.Struct:
		properties := map[string]any{}
		required := []string{}
		for index := 0; index < valueType.NumFields(); index++ {
			field := valueType.Field(index)
			if !field.Exported() || field.Embedded() {
				if field.Embedded() {
					return nil, false
				}
				continue
			}
			tag := reflect.StructTag(valueType.Tag(index)).Get("json")
			options := strings.Split(tag, ",")
			name := options[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name()
			}
			schema, ok := goJSONSchema(field.Type(), response, visiting, depth+1)
			if !ok {
				return nil, false
			}
			properties[name] = schema
			omitEmpty := false
			for _, option := range options[1:] {
				omitEmpty = omitEmpty || option == "omitempty"
			}
			if response && !omitEmpty {
				required = append(required, name)
			}
		}
		sort.Strings(required)
		schema := map[string]any{"type": "object", "properties": properties}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema, true
	default:
		return nil, false
	}
}

func calledFunctionName(info *types.Info, expression ast.Expr) string {
	function, ok := calledObject(info, expression).(*types.Func)
	if !ok {
		return ""
	}
	return qualifiedObjectName(function)
}

func objectForIdentifier(info *types.Info, expression ast.Expr) types.Object {
	identifier, ok := expression.(*ast.Ident)
	if !ok {
		return nil
	}
	if object := info.Uses[identifier]; object != nil {
		return object
	}
	return info.Defs[identifier]
}

func contextTimeoutForExpression(info *types.Info, expression ast.Expr, timeouts map[types.Object]requestTimeout) requestTimeout {
	if object := objectForIdentifier(info, expression); object != nil {
		if timeout := timeouts[object]; timeout.resolution != "" {
			return timeout
		}
	}
	if call, ok := expression.(*ast.CallExpr); ok {
		packagePath, symbol := splitQualifiedTarget(calledFunctionName(info, call.Fun))
		if packagePath == "context" && (symbol == "Background" || symbol == "TODO") {
			return requestTimeout{resolution: "absent"}
		}
	}
	return requestTimeout{resolution: "unknown"}
}

func isContextType(value types.Type) bool {
	if value == nil {
		return false
	}
	named, ok := types.Unalias(value).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "context" && named.Obj().Name() == "Context"
}

func isContextDerivation(symbol string) bool {
	switch symbol {
	case "WithCancel", "WithCancelCause", "WithDeadline", "WithDeadlineCause", "WithTimeout", "WithTimeoutCause":
		return true
	default:
		return false
	}
}

func cancellationForExpression(info *types.Info, expression ast.Expr, contexts map[types.Object]string) string {
	if object := objectForIdentifier(info, expression); object != nil {
		if resolution := contexts[object]; resolution != "" {
			return resolution
		}
	}
	if call, ok := expression.(*ast.CallExpr); ok {
		packagePath, symbol := splitQualifiedTarget(calledFunctionName(info, call.Fun))
		if packagePath == "context" {
			if symbol == "Background" || symbol == "TODO" {
				return "absent"
			}
			if isContextDerivation(symbol) && len(call.Args) > 0 {
				return cancellationForExpression(info, call.Args[0], contexts)
			}
		}
	}
	return "unknown"
}

func resolveCancellation(info *types.Info, call *ast.CallExpr, target string, contexts map[types.Object]string, requests map[types.Object]httpRequestMetadata) string {
	packagePath, symbol := splitQualifiedTarget(target)
	if strings.HasPrefix(packagePath, "net/http") {
		switch symbol {
		case "NewRequestWithContext":
			if len(call.Args) > 0 {
				return cancellationForExpression(info, call.Args[0], contexts)
			}
			return "unknown"
		case "NewRequest", "Get", "Head", "Post", "PostForm":
			return "absent"
		case "Do":
			if len(call.Args) > 0 {
				if object := objectForIdentifier(info, call.Args[0]); object != nil {
					if request, ok := requests[object]; ok {
						return request.cancellation
					}
				}
			}
			return "unknown"
		}
	}
	if strings.HasPrefix(packagePath, "database/sql") || strings.HasPrefix(packagePath, "github.com/jmoiron/sqlx") {
		if isDatabaseContextMethod(symbol) {
			if len(call.Args) > 0 {
				return cancellationForExpression(info, call.Args[0], contexts)
			}
			return "unknown"
		}
		if isDatabaseOperation(symbol) {
			return "absent"
		}
	}
	if packagePath == "os/exec" {
		if symbol == "CommandContext" {
			if len(call.Args) > 0 {
				return cancellationForExpression(info, call.Args[0], contexts)
			}
			return "unknown"
		}
		if symbol == "Command" {
			return "absent"
		}
	}
	return ""
}

func isDatabaseContextMethod(symbol string) bool {
	switch symbol {
	case "QueryContext", "QueryRowContext", "ExecContext", "GetContext", "SelectContext", "NamedExecContext":
		return true
	default:
		return false
	}
}

func isDatabaseOperation(symbol string) bool {
	return strings.HasPrefix(symbol, "Query") || strings.HasPrefix(symbol, "QueryRow") || strings.HasPrefix(symbol, "Exec") || symbol == "Get" || symbol == "Select" || symbol == "NamedExec"
}

func newHTTPRequestMetadata(info *types.Info, call *ast.CallExpr, target string, timeout requestTimeout) httpRequestMetadata {
	method, path, requestResolution := resolveHTTPClientRequest(info, call, target)
	destination, destinationResolution := resolveNetworkDestination(info, call, target)
	scheme, schemeResolution := resolveHTTPScheme(info, call, target)
	return httpRequestMetadata{
		method: method, path: path, requestResolution: requestResolution,
		destination: destination, destinationResolution: destinationResolution,
		scheme: scheme, schemeResolution: schemeResolution,
		timeout: timeout,
	}
}

func resolveHTTPTimeout(info *types.Info, call *ast.CallExpr, target string, contexts, requests map[types.Object]requestTimeout) requestTimeout {
	packagePath, symbol := splitQualifiedTarget(target)
	if !strings.HasPrefix(packagePath, "net/http") {
		return requestTimeout{}
	}
	clientMethod := strings.Contains(packagePath, "(*Client)")
	switch symbol {
	case "NewRequestWithContext":
		if len(call.Args) == 0 {
			return requestTimeout{resolution: "unknown"}
		}
		return contextTimeoutForExpression(info, call.Args[0], contexts)
	case "NewRequest":
		return requestTimeout{resolution: "unknown"}
	case "Do":
		if len(call.Args) == 0 {
			return requestTimeout{resolution: "unknown"}
		}
		if object := objectForIdentifier(info, call.Args[0]); object != nil {
			if timeout := requests[object]; timeout.resolution != "" {
				return timeout
			}
		}
		return requestTimeout{resolution: "unknown"}
	case "Get", "Head", "Post", "PostForm":
		if clientMethod {
			return requestTimeout{resolution: "unknown"}
		}
		return requestTimeout{resolution: "absent"}
	default:
		return requestTimeout{}
	}
}

func resolveDatabaseTimeout(info *types.Info, call *ast.CallExpr, target string, contexts map[types.Object]requestTimeout) requestTimeout {
	packagePath, symbol := splitQualifiedTarget(target)
	if !(strings.HasPrefix(packagePath, "database/sql") || strings.HasPrefix(packagePath, "github.com/jmoiron/sqlx")) {
		return requestTimeout{}
	}
	if !(strings.HasPrefix(symbol, "Query") || strings.HasPrefix(symbol, "QueryRow") || strings.HasPrefix(symbol, "Exec") || symbol == "Get" || symbol == "Select" || symbol == "NamedExec") {
		return requestTimeout{}
	}
	contextMethod := symbol == "QueryContext" || symbol == "QueryRowContext" || symbol == "ExecContext" ||
		symbol == "GetContext" || symbol == "SelectContext" || symbol == "NamedExecContext"
	if !contextMethod {
		return requestTimeout{resolution: "absent"}
	}
	if len(call.Args) == 0 {
		return requestTimeout{resolution: "unknown"}
	}
	return contextTimeoutForExpression(info, call.Args[0], contexts)
}

func resolveHTTPResponseStatus(info *types.Info, call *ast.CallExpr, target string) (int64, string) {
	packagePath, symbol := splitQualifiedTarget(target)
	if packagePath != "net/http" {
		return 0, ""
	}
	argumentIndex := -1
	switch symbol {
	case "WriteHeader":
		argumentIndex = 0
	case "Error":
		argumentIndex = 2
	case "Redirect":
		argumentIndex = 3
	case "NotFound":
		return 404, "exact"
	default:
		return 0, ""
	}
	if argumentIndex >= len(call.Args) {
		return 0, "unknown"
	}
	value, ok := info.Types[call.Args[argumentIndex]]
	if !ok || value.Value == nil || value.Value.Kind() != constant.Int {
		return 0, "unknown"
	}
	status, ok := constant.Int64Val(value.Value)
	if !ok {
		return 0, "unknown"
	}
	return status, "exact"
}

func splitQualifiedTarget(target string) (string, string) {
	index := strings.LastIndexByte(target, '.')
	if index <= 0 || index == len(target)-1 {
		return "", ""
	}
	return target[:index], target[index+1:]
}

func networkHost(value string) string {
	if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	if !strings.ContainsAny(value, "/?#@") {
		if parsed, err := url.Parse("https://" + value); err == nil {
			return parsed.Hostname()
		}
	}
	return ""
}

// buildSSAEdges supplements syntax-level call sites with CHA targets. SSA gives
// function literals their own callers, while CHA resolves concrete
// implementations for interface calls whose receiver types occur in the
// loaded program. It does not claim to resolve arbitrary reflection or values
// loaded from outside the repository.
func buildSSAEdges(analysis Analysis) (calls []Call, diagnostics []Diagnostic, coverage string, flows []ssaFunctionFlow, dataFlow DataFlowGraph) {
	coverage = "complete"
	defer func() {
		if recover() != nil {
			diagnostics = append(diagnostics, Diagnostic{Code: "ssa_build_failed", Message: "SSA call-graph construction failed"})
			calls = nil
			flows = nil
			coverage = "partial"
			dataFlow = DataFlowGraph{Coverage: "partial", Diagnostics: []Diagnostic{{Code: "data_flow_ssa_build_failed", Message: "SSA data-flow construction failed"}}}
		}
	}()
	if len(analysis.Packages) == 0 {
		return nil, nil, "complete", nil, DataFlowGraph{Coverage: "partial", Diagnostics: []Diagnostic{{Code: "data_flow_no_packages", Message: "no analyzed Go package is available for SSA data-flow analysis"}}}
	}
	fset := analysis.Packages[0].fileSet
	if fset == nil {
		return nil, []Diagnostic{{Code: "ssa_missing_fileset", Message: "SSA construction requires a shared Go file set"}}, "partial", nil, DataFlowGraph{Coverage: "partial", Diagnostics: []Diagnostic{{Code: "data_flow_missing_fileset", Message: "SSA data-flow analysis requires source position information"}}}
	}
	program := ssa.NewProgram(fset, ssa.InstantiateGenerics)
	functionIDs := make(map[*ssa.Function]string)
	functionList := make([]*ssa.Function, 0)
	createdPackages := make(map[*types.Package]bool)
	for _, pkg := range analysis.Packages {
		if !pkg.TypeChecked || pkg.typesPackage == nil || pkg.typeInfo == nil {
			diagnostics = append(diagnostics, Diagnostic{Code: "ssa_missing_types", Message: "SSA construction requires complete type information for every package"})
			return nil, diagnostics, "partial", nil, DataFlowGraph{Coverage: "partial", Diagnostics: []Diagnostic{{Code: "data_flow_ssa_missing_types", Message: "SSA data-flow analysis requires complete type information"}}}
		}
		program.CreatePackage(pkg.typesPackage, pkg.astFiles, pkg.typeInfo, true)
		createdPackages[pkg.typesPackage] = true
	}
	for _, pkg := range analysis.Packages {
		for _, imported := range pkg.typesPackage.Imports() {
			if imported == nil || createdPackages[imported] {
				continue
			}
			program.CreatePackage(imported, nil, nil, true)
			createdPackages[imported] = true
		}
	}
	// Build analyzed packages synchronously. Dependency implementations are
	// kept opaque so unsupported generic code outside the repository cannot
	// panic in the SSA builder or be mistaken for analyzed application code.
	for _, pkg := range analysis.Packages {
		ssaPackage := program.Package(pkg.typesPackage)
		if !buildSSAPackage(ssaPackage) {
			diagnostics = append(diagnostics, Diagnostic{Code: "ssa_build_failed", Message: "SSA construction failed for a Go package"})
			dataFlow = DataFlowGraph{Coverage: "partial", Diagnostics: []Diagnostic{{Code: "data_flow_ssa_build_failed", Message: "SSA data-flow construction failed"}}}
			return nil, diagnostics, "partial", nil, dataFlow
		}
	}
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
		functionIDs[function] = fmt.Sprintf("%s#literal:%d:%d", path, position.Line, position.Column)
	}
	flows = snapshotSSAFunctions(functionList, functionIDs, fset, analysis)
	dataFlow = snapshotSSADataFlow(functionList, functionIDs, fset, analysis)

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
			semanticTarget := functionName(target)
			if object := target.Object(); object != nil {
				semanticTarget = qualifiedObjectName(object)
			}
			item := Call{
				Caller:         callerID,
				Target:         ssaFunctionName(target, functionIDs),
				SemanticTarget: semanticTarget,
				Kind:           ssaCallKind(edge.Site),
				Resolution:     "exact",
				File:           relativePathForPosition(analysis, position.Filename),
				Line:           position.Line,
				Column:         position.Column,
				SSAOperationID: ssaOperationID(caller, edge.Site, callerID),
			}
			common := edge.Site.Common()
			if common != nil && len(common.Args) > 0 {
				argumentIndex := 0
				if common.Method != nil || target.Signature.Recv() != nil {
					argumentIndex = 1
				}
				if argumentIndex < len(common.Args) {
					item.DatabaseQueryValueID = ssaValueID(caller, common.Args[argumentIndex], callerID)
					if argument, ok := common.Args[argumentIndex].(*ssa.Const); ok && argument.Value != nil && argument.Value.Kind() == constant.String {
						item.StringArgument = constant.StringVal(argument.Value)
					} else if item.DatabaseQueryValueID != "" {
						item.StringArgument = "<dynamic>"
					}
				}
			}
			if common != nil && len(common.Args) > 0 {
				receiver := target.Signature.Recv()
				if receiver == nil {
					if object := target.Object(); object != nil {
						if signature, ok := object.Type().(*types.Signature); ok {
							receiver = signature.Recv()
						}
					}
				}
				if receiver != nil || isKnownDatabaseWriteMethod(target) {
					item.SSAReceiverValueID = ssaValueID(caller, common.Args[0], callerID)
					item.SSAReceiverType = types.TypeString(common.Args[0].Type(), func(pkg *types.Package) string { return pkg.Path() })
				}
			}
			if common != nil && common.Method != nil && common.Value != nil {
				if _, isInterface := common.Value.Type().Underlying().(*types.Interface); isInterface {
					item.Kind = "interface"
					item.Resolution = "possible"
					item.Interface = interfaceName(common.Value.Type())
					if receiver := target.Signature.Recv(); receiver != nil {
						item.Target = types.TypeString(receiver.Type(), func(pkg *types.Package) string { return pkg.Path() }) + "." + common.Method.Name()
					} else {
						item.Target = functionName(target)
					}
				} else {
					if object := target.Object(); object != nil {
						item.Target = qualifiedObjectName(object)
					} else {
						item.Target = functionName(target)
					}
				}
			}
			if target.Pkg != nil && target.Pkg.Pkg != nil && !isAnalyzedPackage(analysis, target.Pkg.Pkg.Path()) {
				item.Resolution = "external"
			}
			calls = append(calls, item)
		}
	}
	for _, function := range functionList {
		callerID := functionIDs[function]
		if callerID == "" {
			continue
		}
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				site, ok := instruction.(ssa.CallInstruction)
				if !ok {
					continue
				}
				common := site.Common()
				if common == nil || common.Method == nil || common.Value == nil ||
					common.Method.Name() != "Write" || interfaceName(common.Value.Type()) != "ResponseWriter" {
					continue
				}
				position := fset.Position(site.Pos())
				if !position.IsValid() {
					continue
				}
				calls = append(calls, Call{
					Caller: callerID, Target: qualifiedObjectName(common.Method), Kind: "interface",
					Resolution: "possible", Interface: "ResponseWriter",
					File: relativePathForPosition(analysis, position.Filename), Line: position.Line, Column: position.Column,
					ResponseBodyResolution: "exact", SSAOperationID: ssaOperationID(function, site, callerID),
				})
			}
		}
	}
	return calls, diagnostics, "complete", flows, dataFlow
}

func buildSSAPackage(pkg *ssa.Package) (ok bool) {
	if pkg == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	pkg.Build()
	return true
}

func snapshotSSAFunctions(functions []*ssa.Function, functionIDs map[*ssa.Function]string, fset *token.FileSet, analysis Analysis) []ssaFunctionFlow {
	result := make([]ssaFunctionFlow, 0, len(functions))
	for _, function := range functions {
		id := functionIDs[function]
		if id == "" || len(function.Blocks) == 0 {
			continue
		}
		flow := ssaFunctionFlow{ID: id, Blocks: make([]ssaBlockFlow, 0, len(function.Blocks))}
		for _, block := range function.Blocks {
			item := ssaBlockFlow{Index: block.Index, Successors: make([]int, 0, len(block.Succs)), Instructions: make([]ssaInstructionFlow, 0, len(block.Instrs))}
			for _, successor := range block.Succs {
				item.Successors = append(item.Successors, successor.Index)
			}
			if len(block.Instrs) > 0 {
				if branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If); ok {
					item.Branch = true
					item.Condition = ssaBranchCondition(branch.Cond)
				}
			}
			for index, instruction := range block.Instrs {
				position := fset.Position(instruction.Pos())
				file := ""
				if position.IsValid() {
					file = relativePathForPosition(analysis, position.Filename)
				}
				kind := fmt.Sprintf("%T", instruction)
				kind = strings.TrimPrefix(kind, "*ssa.")
				switch instruction := instruction.(type) {
				case *ssa.UnOp:
					if instruction.Op == token.ARROW {
						kind = "Receive"
					}
				case *ssa.Send:
					kind = "Send"
				case *ssa.Select:
					kind = "Select"
				}
				targetID := ""
				condition := ""
				if branch, ok := instruction.(*ssa.If); ok {
					condition = ssaBranchCondition(branch.Cond)
				}
				if site, ok := instruction.(ssa.CallInstruction); ok {
					if target := site.Common().StaticCallee(); target != nil {
						targetID = ssaFunctionName(target, functionIDs)
					} else if call, ok := site.(*ssa.Call); ok {
						if builtin, ok := call.Common().Value.(*ssa.Builtin); ok {
							targetID = "builtin:" + builtin.Name()
						}
					}
				}
				item.Instructions = append(item.Instructions, ssaInstructionFlow{BlockIndex: block.Index, Index: index, Kind: kind, Target: targetID, Condition: condition, File: file, Line: position.Line, Column: position.Column})
			}
			flow.Blocks = append(flow.Blocks, item)
		}
		result = append(result, flow)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func ssaBranchCondition(value ssa.Value) string {
	comparison, ok := value.(*ssa.BinOp)
	if !ok || (comparison.Op != token.EQL && comparison.Op != token.NEQ) {
		return ""
	}
	if !((isNilSSAValue(comparison.X) && implementsError(comparison.Y.Type())) ||
		(isNilSSAValue(comparison.Y) && implementsError(comparison.X.Type()))) {
		return ""
	}
	if comparison.Op == token.NEQ {
		return "error_non_nil"
	}
	return "error_nil"
}

func isNilSSAValue(value ssa.Value) bool {
	constant, ok := value.(*ssa.Const)
	return ok && constant.IsNil()
}

func implementsError(valueType types.Type) bool {
	errorObject := types.Universe.Lookup("error")
	if errorObject == nil {
		return false
	}
	errorType, ok := errorObject.Type().Underlying().(*types.Interface)
	return ok && types.Implements(valueType, errorType)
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

func ssaOperationID(function *ssa.Function, site ssa.CallInstruction, functionID string) string {
	if function == nil || site == nil || functionID == "" {
		return ""
	}
	for _, block := range function.Blocks {
		for index, instruction := range block.Instrs {
			if instruction == site {
				return fmt.Sprintf("%s#ssa:%d:%d", functionID, block.Index, index)
			}
		}
	}
	return ""
}

func ssaValueID(function *ssa.Function, value ssa.Value, functionID string) string {
	if function == nil || value == nil || functionID == "" {
		return ""
	}
	for index, parameter := range function.Params {
		if parameter == value {
			return fmt.Sprintf("%s#value:param:%d", functionID, index)
		}
	}
	for index, variable := range function.FreeVars {
		if variable == value {
			return fmt.Sprintf("%s#value:freevar:%d", functionID, index)
		}
	}
	for _, block := range function.Blocks {
		for index, instruction := range block.Instrs {
			if result, ok := instruction.(ssa.Value); ok && result == value {
				return fmt.Sprintf("%s#value:%d:%d", functionID, block.Index, index)
			}
		}
	}
	return ""
}

func isKnownDatabaseWriteMethod(target *ssa.Function) bool {
	if target == nil || target.Pkg == nil || target.Pkg.Pkg == nil {
		return false
	}
	packagePath, symbol := target.Pkg.Pkg.Path(), target.Name()
	switch packagePath {
	case "database/sql", "github.com/jmoiron/sqlx":
		return strings.HasPrefix(symbol, "Exec") || strings.HasPrefix(symbol, "NamedExec")
	case "gorm.io/gorm":
		return symbol == "Create" || symbol == "Save" || strings.HasPrefix(symbol, "Update") || symbol == "Delete" || symbol == "Exec"
	default:
		return false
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
	responseBodies := make(map[string]string)
	for _, call := range existing {
		if call.ResponseBodyResolution != "" {
			responseBodies[responseBodyCallKey(call)] = call.ResponseBodyResolution
		}
	}
	seen := make(map[string]int, len(existing)+len(added))
	deferredSites := make(map[string]int)
	for index, call := range existing {
		seen[callKey(call)] = index
		if call.Kind == "defer" {
			deferredSites[deferredCallLineKey(call)] = index
		}
	}
	for _, call := range added {
		if call.SSAOperationID != "" && call.Interface != "" {
			bestIndex, bestDistance := -1, int(^uint(0)>>1)
			addedMethod := callMethodName(call.Target)
			for index, existingCall := range existing {
				if existingCall.Interface == "" || existingCall.File != call.File ||
					existingCall.Line != call.Line || existingCall.Caller != call.Caller {
					continue
				}
				existingMethod := callMethodName(existingCall.Target)
				if existingMethod != addedMethod {
					continue
				}
				distance := existingCall.Column - call.Column
				if distance < 0 {
					distance = -distance
				}
				if distance < bestDistance {
					bestIndex, bestDistance = index, distance
				}
			}
			if bestIndex >= 0 {
				mergeSSAAttributes(&existing[bestIndex], call)
			}
		}
		if call.ResponseBodyResolution == "" {
			call.ResponseBodyResolution = responseBodies[responseBodyCallKey(call)]
		}
		if index, ok := deferredSites[deferredCallLineKey(call)]; call.Kind == "defer" && ok {
			mergeSSAAttributes(&existing[index], call)
			continue
		}
		key := callKey(call)
		if call.ResponseBodyResolution != "" && call.SSAOperationID != "" {
			bestIndex, bestDistance := -1, int(^uint(0)>>1)
			for index, existingCall := range existing {
				if existingCall.ResponseBodyResolution == "" || responseBodyCallKey(existingCall) != responseBodyCallKey(call) {
					continue
				}
				distance := existingCall.Column - call.Column
				if distance < 0 {
					distance = -distance
				}
				if distance < bestDistance {
					bestIndex, bestDistance = index, distance
				}
			}
			if bestIndex >= 0 {
				mergeSSAAttributes(&existing[bestIndex], call)
				continue
			}
		}
		if index, ok := seen[key]; ok {
			mergeSSAAttributes(&existing[index], call)
			continue
		}
		index := len(existing)
		existing = append(existing, call)
		seen[key] = index
		if call.Kind == "defer" {
			deferredSites[deferredCallLineKey(call)] = index
		}
	}
	return existing
}

func mergeSSAAttributes(existing *Call, added Call) {
	if existing.CancellationResolution == "" || existing.CancellationResolution == "unknown" && added.CancellationResolution != "" && added.CancellationResolution != "unknown" {
		existing.CancellationResolution = added.CancellationResolution
	}
	if existing.RequestTimeoutResolution != "exact" && added.RequestTimeoutResolution == "exact" {
		existing.RequestTimeoutNanos = added.RequestTimeoutNanos
		existing.RequestTimeoutResolution = added.RequestTimeoutResolution
	} else if existing.RequestTimeoutResolution == "" && added.RequestTimeoutResolution != "" {
		existing.RequestTimeoutNanos = added.RequestTimeoutNanos
		existing.RequestTimeoutResolution = added.RequestTimeoutResolution
	}
	if existing.RequestMethod == "" {
		existing.RequestMethod = added.RequestMethod
	}
	if existing.RequestPath == "" {
		existing.RequestPath = added.RequestPath
	}
	if existing.RequestResolution == "" {
		existing.RequestResolution = added.RequestResolution
	}
	if existing.RequestSchemeResolution == "" {
		existing.RequestScheme = added.RequestScheme
		existing.RequestSchemeResolution = added.RequestSchemeResolution
	}
	if existing.DestinationResolution == "" {
		existing.Destination = added.Destination
		existing.DestinationResolution = added.DestinationResolution
	}
	if existing.DatabaseQueryValueID == "" {
		existing.DatabaseQueryValueID = added.DatabaseQueryValueID
	}
	if existing.StringArgument == "" {
		existing.StringArgument = added.StringArgument
	}
	if existing.SSAOperationID == "" {
		existing.SSAOperationID = added.SSAOperationID
	}
	if existing.SSAReceiverValueID == "" {
		existing.SSAReceiverValueID = added.SSAReceiverValueID
	}
	if existing.SSAReceiverType == "" {
		existing.SSAReceiverType = added.SSAReceiverType
	}
}

func attachMissingSSAOperationIDs(calls []Call, functions []ssaFunctionFlow) {
	for index := range calls {
		call := &calls[index]
		if call.SSAOperationID != "" || call.Interface == "" {
			continue
		}
		bestID, bestDistance, tied := "", int(^uint(0)>>1), false
		for _, function := range functions {
			if function.ID != call.Caller {
				continue
			}
			for _, block := range function.Blocks {
				for _, instruction := range block.Instructions {
					if instruction.Kind != "Call" || instruction.File != call.File || instruction.Line != call.Line {
						continue
					}
					if instruction.Target != "" && callMethodName(instruction.Target) != callMethodName(call.Target) {
						continue
					}
					distance := instruction.Column - call.Column
					if distance < 0 {
						distance = -distance
					}
					if distance < bestDistance {
						bestID = fmt.Sprintf("%s#ssa:%d:%d", function.ID, instruction.BlockIndex, instruction.Index)
						bestDistance = distance
						tied = false
					} else if distance == bestDistance {
						tied = true
					}
				}
			}
		}
		if bestID != "" && !tied {
			call.SSAOperationID = bestID
		}
	}
}

func callMethodName(target string) string {
	if index := strings.LastIndexByte(target, '.'); index >= 0 {
		return target[index+1:]
	}
	return target
}

func deferredCallLineKey(call Call) string {
	return fmt.Sprintf("%s:%d:%s:%s", call.File, call.Line, call.Caller, call.Target)
}

func callKey(call Call) string {
	return fmt.Sprintf("%s:%d:%d:%s:%s", call.File, call.Line, call.Column, call.Caller, call.Target)
}

func responseBodyCallKey(call Call) string {
	_, symbol := splitQualifiedTarget(call.Target)
	return fmt.Sprintf("%s:%d:%s:%s", call.File, call.Line, call.Caller, symbol)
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

func interfaceName(value types.Type) string {
	value = types.Unalias(value)
	if pointer, ok := value.(*types.Pointer); ok {
		value = types.Unalias(pointer.Elem())
	}
	named, ok := value.(*types.Named)
	if !ok {
		return ""
	}
	if _, ok := named.Underlying().(*types.Interface); !ok {
		return ""
	}
	return named.Obj().Name()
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
