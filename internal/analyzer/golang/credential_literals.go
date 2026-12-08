package golang

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"sort"
)

// StringLiteralDeclaration identifies a constant string initializer without
// retaining the literal contents in the analysis result.
type StringLiteralDeclaration struct {
	Declaration string
	File        string
	Line        int
	Column      int
}

// ExtractStringLiteralDeclarations returns top-level string declarations with
// compile-time constant values. It never returns the string contents.
func ExtractStringLiteralDeclarations(analysis Analysis) []StringLiteralDeclaration {
	var literals []StringLiteralDeclaration
	for _, sourcePackage := range analysis.Packages {
		if sourcePackage.typeInfo == nil || sourcePackage.fileSet == nil {
			continue
		}
		for _, file := range sourcePackage.astFiles {
			for _, declaration := range file.Decls {
				group, ok := declaration.(*ast.GenDecl)
				if !ok || (group.Tok != token.CONST && group.Tok != token.VAR) {
					continue
				}
				for _, specification := range group.Specs {
					values, ok := specification.(*ast.ValueSpec)
					if !ok {
						continue
					}
					kind := "var"
					if group.Tok == token.CONST {
						kind = "const"
					}
					for _, name := range values.Names {
						object := sourcePackage.typeInfo.Defs[name]
						if object == nil || !isStringLiteralType(object.Type()) {
							continue
						}
						constantString := false
						if value, ok := object.(*types.Const); ok && value.Val().Kind() == constant.String {
							constantString = true
						} else {
							for _, expression := range values.Values {
								if typed, ok := sourcePackage.typeInfo.Types[expression]; ok && typed.Value != nil && typed.Value.Kind() == constant.String {
									constantString = true
									break
								}
							}
						}
						if !constantString {
							continue
						}
						position := sourcePackage.fileSet.Position(name.Pos())
						path := relativePathForPosition(analysis, position.Filename)
						declarationID := ""
						for _, candidate := range sourcePackage.Declarations {
							if candidate.Kind == kind && candidate.Name == name.Name && candidate.File == path && candidate.Line == position.Line {
								declarationID = candidate.ID
								break
							}
						}
						if declarationID != "" {
							literals = append(literals, StringLiteralDeclaration{Declaration: declarationID, File: path, Line: position.Line, Column: position.Column})
						}
					}
				}
			}
		}
	}
	sort.Slice(literals, func(i, j int) bool {
		if literals[i].File != literals[j].File {
			return literals[i].File < literals[j].File
		}
		if literals[i].Line != literals[j].Line {
			return literals[i].Line < literals[j].Line
		}
		return literals[i].Column < literals[j].Column
	})
	return literals
}

func isStringLiteralType(value types.Type) bool {
	if value == nil {
		return false
	}
	basic, ok := value.Underlying().(*types.Basic)
	return ok && basic.Kind() == types.String
}
