package golang

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"sort"
)

// TLSVerificationConfiguration records a source-level setting of
// crypto/tls.Config.InsecureSkipVerify without exposing source values.
type TLSVerificationConfiguration struct {
	Function   string
	File       string
	Line       int
	Column     int
	Enabled    bool
	Resolution string
}

// ExtractTLSVerificationConfigurations finds typed composite-literal fields
// and direct selector assignments. It marks non-constant values unknown.
func ExtractTLSVerificationConfigurations(analysis Analysis) []TLSVerificationConfiguration {
	var configurations []TLSVerificationConfiguration
	for _, sourcePackage := range analysis.Packages {
		if sourcePackage.typeInfo == nil || sourcePackage.fileSet == nil {
			continue
		}
		for _, file := range sourcePackage.astFiles {
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil {
					continue
				}
				position := sourcePackage.fileSet.Position(function.Pos())
				path := relativePathForPosition(analysis, position.Filename)
				functionID := ""
				for _, candidate := range sourcePackage.Declarations {
					if candidate.Kind == "function" && candidate.Name == function.Name.Name && candidate.File == path && candidate.Line == position.Line {
						functionID = candidate.ID
						break
					}
				}
				ast.Inspect(function.Body, func(node ast.Node) bool {
					if _, nested := node.(*ast.FuncLit); nested {
						return false
					}
					switch current := node.(type) {
					case *ast.CompositeLit:
						if !isTLSConfigType(sourcePackage.typeInfo.Types[current].Type) {
							return true
						}
						for _, element := range current.Elts {
							field, ok := element.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							identifier, ok := field.Key.(*ast.Ident)
							if !ok || identifier.Name != "InsecureSkipVerify" {
								continue
							}
							configurations = appendTLSConfiguration(configurations, analysis, sourcePackage, functionID, field.Value)
						}
					case *ast.AssignStmt:
						if current.Tok != token.ASSIGN {
							return true
						}
						for index, left := range current.Lhs {
							selector, ok := left.(*ast.SelectorExpr)
							if !ok || selector.Sel.Name != "InsecureSkipVerify" || !isTLSConfigType(sourcePackage.typeInfo.Selections[selector].Recv()) || index >= len(current.Rhs) {
								continue
							}
							configurations = appendTLSConfiguration(configurations, analysis, sourcePackage, functionID, current.Rhs[index])
						}
					}
					return true
				})
			}
		}
	}
	sort.Slice(configurations, func(i, j int) bool {
		left, right := configurations[i], configurations[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		return left.Column < right.Column
	})
	return configurations
}

func appendTLSConfiguration(configurations []TLSVerificationConfiguration, analysis Analysis, sourcePackage Package, functionID string, value ast.Expr) []TLSVerificationConfiguration {
	position := sourcePackage.fileSet.Position(value.Pos())
	resolution := "unknown"
	enabled := false
	if typed, ok := sourcePackage.typeInfo.Types[value]; ok && typed.Value != nil && typed.Value.Kind() == constant.Bool {
		enabled = constant.BoolVal(typed.Value)
		resolution = "exact"
	}
	return append(configurations, TLSVerificationConfiguration{
		Function: functionID, File: relativePathForPosition(analysis, position.Filename),
		Line: position.Line, Column: position.Column, Enabled: enabled, Resolution: resolution,
	})
}

func isTLSConfigType(value types.Type) bool {
	if value == nil {
		return false
	}
	if pointer, ok := value.(*types.Pointer); ok {
		value = pointer.Elem()
	}
	named, ok := value.(*types.Named)
	return ok && named.Obj().Name() == "Config" && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "crypto/tls"
}
