// Package golang extracts Go syntax, declarations, and type information from
// source files selected by the Repository Loader.
package golang

import (
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	loader "github.com/kimata1007/codepolicy/internal/loader/golang"
)

// Analysis is an intermediate, language-specific result for System Model
// construction. Paths are repository-relative and source literals are omitted.
type Analysis struct {
	Packages           []Package
	Dependencies       []Dependency
	DependencyCoverage string
	Diagnostics        []Diagnostic
	Coverage           Coverage
}

type Package struct {
	ImportPath        string
	Name              string
	Files             []string
	Declarations      []Declaration
	TypeChecked       bool
	fileSet           *token.FileSet
	astFiles          []*ast.File
	typeInfo          *types.Info
	typesPackage      *types.Package
	sourcePaths       map[string]string
	unresolvedImports map[string]bool
}

type Declaration struct {
	ID       string
	Kind     string
	Name     string
	File     string
	Line     int
	Exported bool
	Type     string
}

type Diagnostic struct {
	Code    string
	Path    string
	Message string
}

type Coverage struct {
	Syntax string
	Types  string
}

type sourcePackage struct {
	result            Package
	files             []*ast.File
	fileSet           *token.FileSet
	info              *types.Info
	checked           bool
	checking          bool
	typeErr           bool
	typePackage       *types.Package
	unresolvedImports map[string]bool
}

type packageImporter struct {
	base     types.Importer
	packages map[string]*sourcePackage
	check    func(*sourcePackage) (*types.Package, error)
	owner    *sourcePackage
}

func (i packageImporter) Import(importPath string) (*types.Package, error) {
	if pkg := i.packages[importPath]; pkg != nil {
		imported, err := i.check(pkg)
		if err != nil && i.owner != nil {
			i.owner.unresolvedImports[importPath] = true
		}
		return imported, err
	}
	imported, err := i.base.Import(importPath)
	if err != nil && i.owner != nil {
		i.owner.unresolvedImports[importPath] = true
	}
	return imported, err
}

// Analyze parses the selected files and type-checks in-repository packages.
// The fallback importer reads only the installed Go toolchain's export data;
// it does not download or execute external dependencies.
func Analyze(root string, loadedPackages []loader.Package) (Analysis, error) {
	if strings.TrimSpace(root) == "" {
		return Analysis{}, fmt.Errorf("repository root is required")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return Analysis{}, fmt.Errorf("resolve repository root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return Analysis{}, fmt.Errorf("resolve repository root: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return Analysis{}, fmt.Errorf("inspect repository root: %w", err)
	}
	if !info.IsDir() {
		return Analysis{}, fmt.Errorf("repository root is not a directory")
	}

	result := Analysis{Coverage: Coverage{Syntax: "complete", Types: "complete"}}
	fileSet := token.NewFileSet()
	packages := make(map[string]*sourcePackage, len(loadedPackages))
	for _, loaded := range loadedPackages {
		importPath := loaded.ImportPath
		if loaded.Name == path.Base(loaded.ImportPath)+"_test" {
			importPath += "_test"
		}
		if _, exists := packages[importPath]; exists {
			return Analysis{}, fmt.Errorf("duplicate Go package import path %q", importPath)
		}
		unresolvedImports := make(map[string]bool)
		pkg := &sourcePackage{
			result:            Package{ImportPath: importPath, Name: loaded.Name, Files: append([]string(nil), loaded.Files...), sourcePaths: make(map[string]string)},
			fileSet:           fileSet,
			unresolvedImports: unresolvedImports,
		}
		pkg.result.unresolvedImports = unresolvedImports
		for _, source := range loaded.Files {
			filename, rel, pathErr := sourcePath(root, source)
			if pathErr != nil {
				return Analysis{}, pathErr
			}
			pkg.result.sourcePaths[filename] = rel
			parsed, parseErr := parser.ParseFile(fileSet, filename, nil, parser.AllErrors|parser.ParseComments)
			if parsed == nil {
				result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "syntax_error", Path: rel, Message: "Go source file could not be parsed"})
				result.Coverage.Syntax = "partial"
				result.Coverage.Types = "partial"
				continue
			}
			pkg.files = append(pkg.files, parsed)
			if parseErr != nil {
				pkg.typeErr = true
				result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "syntax_error", Path: rel, Message: "Go source file contains syntax errors"})
				result.Coverage.Syntax = "partial"
				result.Coverage.Types = "partial"
			}
		}
		packages[loaded.ImportPath] = pkg
	}

	baseImporter := importer.Default()
	var checkPackage func(*sourcePackage) (*types.Package, error)
	checkPackage = func(pkg *sourcePackage) (*types.Package, error) {
		if pkg.checked {
			return pkg.typePackage, nil
		}
		if pkg.checking {
			return nil, fmt.Errorf("import cycle involving %q", pkg.result.ImportPath)
		}
		pkg.checking = true
		defer func() { pkg.checking = false }()
		pkg.info = &types.Info{
			Types:      make(map[ast.Expr]types.TypeAndValue),
			Defs:       make(map[*ast.Ident]types.Object),
			Uses:       make(map[*ast.Ident]types.Object),
			Selections: make(map[*ast.SelectorExpr]*types.Selection),
			Implicits:  make(map[ast.Node]types.Object),
			Instances:  make(map[*ast.Ident]types.Instance),
		}
		config := types.Config{
			Importer: packageImporter{base: baseImporter, packages: packages, check: checkPackage, owner: pkg},
			Error: func(typeErr error) {
				pkg.typeErr = true
				var diagnostic types.Error
				if errors.As(typeErr, &diagnostic) && diagnostic.Pos.IsValid() {
					position := fileSet.Position(diagnostic.Pos)
					result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "type_error", Path: relativePath(root, position.Filename), Message: "Go type information is incomplete"})
				} else {
					result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "type_error", Message: "Go type information is incomplete"})
				}
			},
		}
		typePackage, checkErr := config.Check(pkg.result.ImportPath, fileSet, pkg.files, pkg.info)
		pkg.checked = true
		pkg.typePackage = typePackage
		if checkErr != nil && !pkg.typeErr {
			pkg.typeErr = true
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "type_error", Message: "Go package could not be type-checked"})
		}
		if pkg.typeErr || typePackage == nil {
			result.Coverage.Types = "partial"
		}
		pkg.result.TypeChecked = typePackage != nil && !pkg.typeErr
		pkg.result.fileSet = fileSet
		pkg.result.astFiles = pkg.files
		pkg.result.typeInfo = pkg.info
		pkg.result.typesPackage = typePackage
		if typePackage != nil {
			collectDeclarations(pkg, fileSet, root)
		}
		return typePackage, checkErr
	}
	for _, pkg := range packages {
		checkPackage(pkg)
	}
	for _, pkg := range packages {
		result.Packages = append(result.Packages, pkg.result)
	}
	sort.Slice(result.Packages, func(i, j int) bool {
		if result.Packages[i].ImportPath == result.Packages[j].ImportPath {
			return result.Packages[i].Name < result.Packages[j].Name
		}
		return result.Packages[i].ImportPath < result.Packages[j].ImportPath
	})
	sort.Slice(result.Diagnostics, func(i, j int) bool {
		if result.Diagnostics[i].Path == result.Diagnostics[j].Path {
			return result.Diagnostics[i].Code < result.Diagnostics[j].Code
		}
		return result.Diagnostics[i].Path < result.Diagnostics[j].Path
	})
	result.Dependencies, result.DependencyCoverage = BuildDependencyGraph(result)
	return result, nil
}

func collectDeclarations(pkg *sourcePackage, fileSet *token.FileSet, root string) {
	for _, file := range pkg.files {
		filename := fileSet.Position(file.Pos()).Filename
		rel := relativePath(root, filename)
		for _, declaration := range file.Decls {
			switch declaration := declaration.(type) {
			case *ast.FuncDecl:
				kind := "function"
				if declaration.Recv != nil {
					kind = "method"
				}
				addDeclaration(pkg, declaration.Name, kind, rel, declaration.Pos(), fileSet)
			case *ast.GenDecl:
				for _, specification := range declaration.Specs {
					switch specification := specification.(type) {
					case *ast.TypeSpec:
						kind := "type"
						if object, ok := pkg.info.Defs[specification.Name]; ok && object != nil {
							if _, ok := object.Type().Underlying().(*types.Interface); ok {
								kind = "interface"
							}
							collectFields(pkg, specification, rel, fileSet)
						}
						addDeclaration(pkg, specification.Name, kind, rel, specification.Pos(), fileSet)
					case *ast.ValueSpec:
						kind := "var"
						if declaration.Tok == token.CONST {
							kind = "const"
						}
						for _, name := range specification.Names {
							addDeclaration(pkg, name, kind, rel, name.Pos(), fileSet)
						}
					}
				}
			}
		}
	}
	sort.Slice(pkg.result.Declarations, func(i, j int) bool {
		left, right := pkg.result.Declarations[i], pkg.result.Declarations[j]
		if left.File == right.File {
			if left.Line == right.Line {
				return left.Name < right.Name
			}
			return left.Line < right.Line
		}
		return left.File < right.File
	})
}

func collectFields(pkg *sourcePackage, specification *ast.TypeSpec, filename string, fileSet *token.FileSet) {
	structure, ok := specification.Type.(*ast.StructType)
	if !ok {
		return
	}
	for _, field := range structure.Fields.List {
		for _, name := range field.Names {
			addDeclaration(pkg, name, "field", filename, name.Pos(), fileSet)
		}
	}
}

func addDeclaration(pkg *sourcePackage, name *ast.Ident, kind, filename string, position token.Pos, fileSet *token.FileSet) {
	if name == nil {
		return
	}
	object := pkg.info.Defs[name]
	declarationType := ""
	if object != nil {
		declarationType = types.TypeString(object.Type(), func(imported *types.Package) string { return imported.Name() })
	}
	line := fileSet.Position(position).Line
	id := fmt.Sprintf("%s:%d:%s:%s", filename, line, kind, name.Name)
	pkg.result.Declarations = append(pkg.result.Declarations, Declaration{
		ID: id, Kind: kind, Name: name.Name, File: filename, Line: line,
		Exported: ast.IsExported(name.Name), Type: declarationType,
	})
}

func sourcePath(root, source string) (string, string, error) {
	if filepath.IsAbs(source) {
		return "", "", fmt.Errorf("source path %q must be repository-relative", source)
	}
	clean := filepath.Clean(filepath.FromSlash(source))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("source path %q escapes the repository root", source)
	}
	filename := filepath.Join(root, clean)
	resolved, err := filepath.EvalSymlinks(filename)
	if err != nil {
		return "", "", fmt.Errorf("resolve source path %q: %w", source, err)
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("source path %q resolves outside the repository root", source)
	}
	return resolved, filepath.ToSlash(rel), nil
}

func relativePath(root, filename string) string {
	rel, err := filepath.Rel(root, filename)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}
