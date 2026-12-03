package golang

import (
	"sort"
	"strconv"
	"strings"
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
	Direct     bool
	Path       []string
	Hops       []DependencyHop
}

// DependencyHop records the import declaration that supports one step of a
// direct or transitive dependency path.
type DependencyHop struct {
	From string
	To   string
	File string
	Line int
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
					Direct:     true,
					Path:       []string{pkg.ImportPath, importPath},
					Hops:       []DependencyHop{{From: pkg.ImportPath, To: importPath, File: relativePathFromPackage(pkg, position.Filename), Line: position.Line}},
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
	dependencies = append(dependencies, indirectDependencies(dependencies, analyzed)...)
	sort.Slice(dependencies, func(i, j int) bool {
		left, right := dependencies[i], dependencies[j]
		if left.From != right.From {
			return left.From < right.From
		}
		if left.To != right.To {
			return left.To < right.To
		}
		if left.Direct != right.Direct {
			return left.Direct
		}
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Line != right.Line {
			return left.Line < right.Line
		}
		return strings.Join(left.Path, "\x00") < strings.Join(right.Path, "\x00")
	})
	return dependencies, coverage
}

func indirectDependencies(direct []Dependency, analyzed map[string]bool) []Dependency {
	adjacency := make(map[string][]Dependency)
	for _, dependency := range direct {
		if dependency.Direct {
			adjacency[dependency.From] = append(adjacency[dependency.From], dependency)
		}
	}
	var result []Dependency
	for root := range analyzed {
		var visit func(current string, path []string, hops []DependencyHop, seen map[string]bool)
		visit = func(current string, path []string, hops []DependencyHop, seen map[string]bool) {
			for _, next := range adjacency[current] {
				if seen[next.To] {
					continue
				}
				nextPath := append(append([]string(nil), path...), next.To)
				nextHops := append(append([]DependencyHop(nil), hops...), next.Hops...)
				if len(nextHops) > 1 {
					first := nextHops[0]
					result = append(result, Dependency{
						From: root, To: next.To, File: first.File, Line: first.Line,
						Resolution: next.Resolution, Direct: false,
						Path: nextPath, Hops: nextHops,
					})
				}
				if analyzed[next.To] && next.Resolution == "internal" {
					seenNext := make(map[string]bool, len(seen)+1)
					for item := range seen {
						seenNext[item] = true
					}
					seenNext[next.To] = true
					visit(next.To, nextPath, nextHops, seenNext)
				}
			}
		}
		visit(root, []string{root}, nil, map[string]bool{root: true})
	}
	return result
}
