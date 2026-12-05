package golang

import (
	"go/ast"
	"go/token"
	"go/types"
	"sort"
)

type ObjectConstruction struct {
	Caller            string
	CallerPackage     string
	TypeDeclarationID string
	TypePackage       string
	TypeName          string
	Operation         string
	Kind              string
	Creator           string
	FactoryTarget     string
	Resolution        string
	File              string
	Line              int
	Column            int
}

func ExtractObjectConstructions(analysis Analysis) []ObjectConstruction {
	var constructions []ObjectConstruction
	for _, pkg := range analysis.Packages {
		if pkg.typeInfo == nil || pkg.fileSet == nil {
			continue
		}
		for _, file := range pkg.astFiles {
			visitor := &objectConstructionVisitor{analysis: analysis, pkg: pkg, result: &constructions}
			ast.Walk(visitor, file)
		}
	}
	sort.Slice(constructions, func(i, j int) bool {
		left, right := constructions[i], constructions[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		if left.Column != right.Column {
			return left.Column < right.Column
		}
		if left.Operation != right.Operation {
			return left.Operation < right.Operation
		}
		return left.TypePackage+"."+left.TypeName < right.TypePackage+"."+right.TypeName
	})
	return constructions
}

type objectConstructionVisitor struct {
	analysis Analysis
	pkg      Package
	caller   string
	creator  string
	result   *[]ObjectConstruction
}

func (v *objectConstructionVisitor) Visit(node ast.Node) ast.Visitor {
	if node == nil {
		return nil
	}
	switch node := node.(type) {
	case *ast.FuncDecl:
		object, _ := v.pkg.typeInfo.Defs[node.Name].(*types.Func)
		caller := ssaDeclaredFunctionID(v.analysis, object)
		creator := ""
		if object != nil {
			creator = object.FullName()
		}
		return &objectConstructionVisitor{analysis: v.analysis, pkg: v.pkg, caller: caller, creator: creator, result: v.result}
	case *ast.FuncLit:
		return &objectConstructionVisitor{analysis: v.analysis, pkg: v.pkg, caller: v.caller, creator: v.creator, result: v.result}
	case *ast.CompositeLit:
		v.add(node, node.Type, "literal", "", true)
	case *ast.CallExpr:
		if v.addCall(node) {
			return v
		}
	}
	return v
}

func (v *objectConstructionVisitor) addCall(call *ast.CallExpr) bool {
	calledObject := callObject(v.pkg.typeInfo, call.Fun)
	if builtin, ok := calledObject.(*types.Builtin); ok && builtin.Name() == "new" {
		if len(call.Args) == 1 {
			v.add(call, call.Args[0], "new", "", true)
		}
		return true
	}
	resultType := v.pkg.typeInfo.TypeOf(call)
	named, ok := namedStructType(resultType)
	if !ok {
		return false
	}
	target := ""
	resolution := "unknown"
	if function, ok := calledObject.(*types.Func); ok {
		target = function.FullName()
		resolution = "exact"
	} else if _, isType := calledObject.(*types.TypeName); isType {
		v.add(call, call.Fun, "conversion", "", true)
		return true
	}
	v.addNamed(call, named, "domain.object.factory_call", "factory_call", target, resolution)
	return true
}

func (v *objectConstructionVisitor) add(node ast.Node, typeExpression ast.Expr, kind, target string, direct bool) {
	var valueType types.Type
	if direct {
		valueType = v.pkg.typeInfo.TypeOf(typeExpression)
	} else {
		valueType = v.pkg.typeInfo.TypeOf(node)
	}
	named, ok := namedStructType(valueType)
	if !ok {
		return
	}
	v.addNamed(node, named, "domain.object.create", kind, target, "exact")
}

func (v *objectConstructionVisitor) addNamed(node ast.Node, named *types.Named, operation, kind, target, resolution string) {
	obj := named.Obj()
	typePackage := ""
	typeDeclarationID := ""
	if obj.Pkg() != nil {
		typePackage = obj.Pkg().Path()
		for _, candidate := range v.analysis.Packages {
			if candidate.typesPackage != obj.Pkg() {
				continue
			}
			for _, declaration := range candidate.Declarations {
				if declaration.Kind == "type" && declaration.Name == obj.Name() {
					typeDeclarationID = declaration.ID
					break
				}
			}
			break
		}
	}
	position := v.pkg.fileSet.Position(node.Pos())
	file := relativePathForPosition(v.analysis, position.Filename)
	if file == "" {
		return
	}
	caller := v.caller
	callerPackage := ""
	if caller == "" {
		callerPackage = v.pkg.ImportPath
	}
	creator := v.creator
	if callerPackage != "" {
		creator = "package:" + callerPackage
	}
	*v.result = append(*v.result, ObjectConstruction{
		Caller: caller, CallerPackage: callerPackage, TypeDeclarationID: typeDeclarationID,
		TypePackage: typePackage, TypeName: obj.Name(), Operation: operation, Kind: kind,
		Creator: creator, FactoryTarget: target, Resolution: resolution,
		File: file, Line: position.Line, Column: position.Column,
	})
}

func callObject(info *types.Info, expression ast.Expr) types.Object {
	switch expression := expression.(type) {
	case *ast.Ident:
		return info.Uses[expression]
	case *ast.SelectorExpr:
		if selection := info.Selections[expression]; selection != nil {
			return selection.Obj()
		}
		return info.Uses[expression.Sel]
	default:
		return nil
	}
}

func namedStructType(valueType types.Type) (*types.Named, bool) {
	if valueType == nil {
		return nil, false
	}
	valueType = types.Unalias(valueType)
	if pointer, ok := valueType.(*types.Pointer); ok {
		valueType = types.Unalias(pointer.Elem())
	}
	named, ok := valueType.(*types.Named)
	if !ok {
		return nil, false
	}
	_, ok = named.Underlying().(*types.Struct)
	return named, ok
}
