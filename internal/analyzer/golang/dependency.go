package golang

import (
	"sort"
	"strconv"
)

// Dependency records one source-level Go import. Resolution distinguishes
// packages analyzed from this repository, external packages, and imports
// whose type information could not be resolved.
type Dependency struct {
	From       string
	To         string
	File       string
	Line       int
	Resolution string
}

// BuildDependencyGraph extracts source-level import edges and retains
// unresolved imports instead of treating them as absent dependencies.
func BuildDependencyGraph(analysis Analysis) ([]Dependency, string) {
	coverage := "complete"
	analyzed := make(map[string]bool, len(analysis.Packages))
	for _, pkg := range analysis.Packages {
		if pkg.typesPackage != nil {
			analyzed[pkg.typesPackage.Path()] = true
		}
	}
	var dependencies []Dependency
	for _, pkg := range analysis.Packages {
		resolved := make(map[string]bool)
		if pkg.typesPackage != nil {
			for _, imported := range pkg.typesPackage.Imports() {
				resolved[imported.Path()] = true
			}
		}
		if pkg.fileSet == nil {
			coverage = "partial"
			continue
		}
		for _, file := range pkg.astFiles {
			for _, specification := range file.Imports {
				importPath, err := strconv.Unquote(specification.Path.Value)
				if err != nil {
					coverage = "partial"
					continue
				}
				position := pkg.fileSet.Position(specification.Pos())
				dependency := Dependency{
					From:       pkg.ImportPath,
					To:         importPath,
					File:       relativePathFromPackage(pkg, position.Filename),
					Line:       position.Line,
					Resolution: "unresolved",
				}
				if pkg.unresolvedImports[importPath] {
					coverage = "partial"
				} else if resolved[importPath] {
					dependency.Resolution = "external"
					if analyzed[importPath] {
						dependency.Resolution = "internal"
					}
				} else {
					coverage = "partial"
				}
				dependencies = append(dependencies, dependency)
			}
		}
	}
	sort.Slice(dependencies, func(i, j int) bool {
		left, right := dependencies[i], dependencies[j]
		if left.From != right.From {
			return left.From < right.From
		}
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		return left.To < right.To
	})
	return dependencies, coverage
}
