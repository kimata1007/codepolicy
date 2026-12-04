// Package golang loads Go repository metadata and source files without running
// repository code or resolving dependencies over the network.
package golang

import (
	"fmt"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
)

const defaultMaxFiles = 100_000
const defaultMaxEntries = 250_000
const maxModuleConfigSize = 1 << 20

// Options configures a bounded, offline repository scan.
type Options struct {
	Root        string
	GOOS        string
	GOARCH      string
	GoVersion   string
	BuildTags   []string
	Excludes    []string
	MaxFiles    int
	MaxEntries  int
	MaxFileSize int64
}

// Result contains only repository-relative paths and import metadata.
type Result struct {
	Root        string
	Workspace   *Workspace
	Conditions  BuildConditions
	Modules     []Module
	Packages    []Package
	Files       []File
	Imports     []Import
	Diagnostics []Diagnostic
	Coverage    Coverage
}

type BuildConditions struct {
	GOOS      string
	GOARCH    string
	GoVersion string
	BuildTags []string
	Excludes  []string
}

type Workspace struct {
	GoVersion string
	Modules   []string
}

type Module struct {
	Path         string
	Dir          string
	GoVersion    string
	Toolchain    string
	Requirements []Requirement
	Replacements []Replacement
}

type Requirement struct {
	Path     string
	Version  string
	Indirect bool
}

type Replacement struct {
	OldPath    string
	OldVersion string
	NewPath    string
	NewVersion string
}

type Package struct {
	ImportPath string
	Dir        string
	Name       string
	Files      []string
}

type File struct {
	Path    string
	Package string
	Imports []string
	Test    bool
}

type Import struct {
	From       string
	File       string
	Path       string
	Resolution string
	ModulePath string
}

type Diagnostic struct {
	Code    string
	Path    string
	Message string
}

type Coverage struct {
	Status          string
	ReasonCode      string
	Reason          string
	UnresolvedCount int
}

// Load discovers in-repository modules, Go files, and import references.
// Symlinks are never followed, project commands are never invoked, and no
// network requests or dependency downloads are made.
func Load(options Options) (Result, error) {
	if strings.TrimSpace(options.Root) == "" {
		return Result{}, fmt.Errorf("repository root is required")
	}
	root, err := filepath.Abs(options.Root)
	if err != nil {
		return Result{}, fmt.Errorf("resolve repository root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return Result{}, fmt.Errorf("resolve repository root: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return Result{}, fmt.Errorf("inspect repository root: %w", err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("repository root %q is not a directory", options.Root)
	}
	if options.MaxFiles <= 0 {
		options.MaxFiles = defaultMaxFiles
	}
	if options.MaxEntries <= 0 {
		options.MaxEntries = defaultMaxEntries
	}
	if options.MaxFileSize <= 0 {
		options.MaxFileSize = 16 << 20
	}
	if options.GOOS == "" {
		options.GOOS = build.Default.GOOS
	}
	if options.GOARCH == "" {
		options.GOARCH = build.Default.GOARCH
	}
	for _, pattern := range options.Excludes {
		if _, err := path.Match(pattern, ""); err != nil && !strings.HasSuffix(pattern, "/...") {
			return Result{}, fmt.Errorf("invalid exclusion pattern %q", pattern)
		}
	}

	result := Result{Root: ".", Coverage: Coverage{Status: "complete"}}
	modules, workspace, diagnostics, err := discoverModules(root, options.MaxEntries)
	if err != nil {
		return Result{}, err
	}
	result.Modules, result.Workspace = modules, workspace
	result.Diagnostics = append(result.Diagnostics, diagnostics...)
	if len(diagnostics) != 0 {
		result.Coverage = incomplete(result.Coverage, "module_discovery", "one or more Go modules could not be resolved")
	}
	if len(modules) == 0 {
		return Result{}, fmt.Errorf("no go.mod or go.work module found under repository root")
	}
	if options.GoVersion == "" {
		options.GoVersion = runtime.Version()
	}
	sort.Strings(options.BuildTags)
	sort.Strings(options.Excludes)
	result.Conditions = BuildConditions{
		GOOS: options.GOOS, GOARCH: options.GOARCH, GoVersion: options.GoVersion,
		BuildTags: append([]string(nil), options.BuildTags...), Excludes: append([]string(nil), options.Excludes...),
	}

	moduleByDir := make(map[string]Module, len(modules))
	for _, module := range modules {
		moduleByDir[filepath.Join(root, filepath.FromSlash(module.Dir))] = module
	}
	context := build.Default
	context.GOOS, context.GOARCH = options.GOOS, options.GOARCH
	context.BuildTags = append([]string(nil), options.BuildTags...)
	context.ReleaseTags = releaseTags(options.GoVersion)

	fileCount := 0
	entryCount := 0
	packageByKey := map[string]*Package{}
	err = filepath.WalkDir(root, func(filename string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk repository: %w", walkErr)
		}
		rel, relErr := filepath.Rel(root, filename)
		if relErr != nil {
			return fmt.Errorf("make repository-relative path: %w", relErr)
		}
		rel = filepath.ToSlash(rel)
		entryCount++
		if entryCount > options.MaxEntries {
			return fmt.Errorf("repository exceeds maximum of %d filesystem entries", options.MaxEntries)
		}
		if entry.IsDir() {
			if filename != root && excludedDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			if filename != root && matchesExclusion(rel, options.Excludes) {
				result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "source_excluded", Path: rel, Message: "source directory was excluded by configuration"})
				result.Coverage = incomplete(result.Coverage, "source_excluded", "one or more source directories were excluded by configuration")
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "symlink_skipped", Path: rel, Message: "symbolic links are not followed"})
			result.Coverage = incomplete(result.Coverage, "symlink_skipped", "symbolic links were excluded from repository loading")
			return nil
		}
		if matchesExclusion(rel, options.Excludes) {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "source_excluded", Path: rel, Message: "source file was excluded by configuration"})
			result.Coverage = incomplete(result.Coverage, "source_excluded", "one or more source files were excluded by configuration")
			return nil
		}
		if filepath.Ext(filename) != ".go" {
			return nil
		}
		if strings.HasPrefix(entry.Name(), ".") || strings.HasPrefix(entry.Name(), "_") {
			return nil
		}
		fileCount++
		if fileCount > options.MaxFiles {
			return fmt.Errorf("repository exceeds maximum of %d Go files", options.MaxFiles)
		}
		dir := filepath.Dir(filename)
		match, matchErr := context.MatchFile(dir, entry.Name())
		if matchErr != nil {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "build_constraint_error", Path: rel, Message: "Go build constraints could not be evaluated"})
			result.Coverage = incomplete(result.Coverage, "build_constraint_error", "one or more Go files had invalid build constraints")
			return nil
		}
		if !match {
			return nil
		}
		fileInfo, statErr := entry.Info()
		if statErr != nil {
			return fmt.Errorf("inspect %s: %w", rel, statErr)
		}
		if fileInfo.Size() > options.MaxFileSize {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "file_too_large", Path: rel, Message: "Go source file exceeds configured size limit"})
			result.Coverage = incomplete(result.Coverage, "file_size_limit", "one or more Go source files exceeded the configured size limit")
			return nil
		}
		fset := token.NewFileSet()
		parsed, parseErr := parser.ParseFile(fset, filename, nil, parser.ImportsOnly|parser.ParseComments)
		if parseErr != nil {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "syntax_error", Path: rel, Message: "Go source contains a syntax error"})
			result.Coverage = incomplete(result.Coverage, "syntax_error", "one or more Go files could not be parsed")
			return nil
		}
		module, ok := nearestModule(root, dir, moduleByDir)
		if !ok {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "file_outside_module", Path: rel, Message: "Go source is not inside a discovered module"})
			result.Coverage = incomplete(result.Coverage, "file_outside_module", "one or more Go files are outside discovered modules")
			return nil
		}
		moduleRoot := filepath.Join(root, filepath.FromSlash(module.Dir))
		packageDir, _ := filepath.Rel(moduleRoot, dir)
		importPath := module.Path
		if packageDir != "." {
			importPath += "/" + filepath.ToSlash(packageDir)
		}
		key := module.Dir + "\x00" + importPath + "\x00" + parsed.Name.Name
		pkg := packageByKey[key]
		if pkg == nil {
			pkg = &Package{ImportPath: importPath, Dir: relDir(root, dir), Name: parsed.Name.Name}
			packageByKey[key] = pkg
		}
		pkg.Files = append(pkg.Files, rel)
		imports := make([]string, 0, len(parsed.Imports))
		for _, spec := range parsed.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "invalid_import", Path: rel, Message: "import path could not be decoded"})
				result.Coverage = incomplete(result.Coverage, "invalid_import", "one or more import paths could not be decoded")
				continue
			}
			imports = append(imports, importPath)
			result.Imports = append(result.Imports, Import{From: pkg.ImportPath, File: rel, Path: importPath})
		}
		sort.Strings(imports)
		result.Files = append(result.Files, File{Path: rel, Package: pkg.ImportPath, Imports: imports, Test: strings.HasSuffix(filename, "_test.go")})
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	for _, pkg := range packageByKey {
		sort.Strings(pkg.Files)
		result.Packages = append(result.Packages, *pkg)
	}
	sort.Slice(result.Modules, func(i, j int) bool { return result.Modules[i].Dir < result.Modules[j].Dir })
	sort.Slice(result.Packages, func(i, j int) bool {
		if result.Packages[i].ImportPath == result.Packages[j].ImportPath {
			if result.Packages[i].Dir == result.Packages[j].Dir {
				return result.Packages[i].Name < result.Packages[j].Name
			}
			return result.Packages[i].Dir < result.Packages[j].Dir
		}
		return result.Packages[i].ImportPath < result.Packages[j].ImportPath
	})
	sort.Slice(result.Files, func(i, j int) bool { return result.Files[i].Path < result.Files[j].Path })
	for i := range result.Imports {
		result.Imports[i] = resolveImport(result.Imports[i], modules)
	}
	sort.Slice(result.Imports, func(i, j int) bool {
		if result.Imports[i].From == result.Imports[j].From {
			if result.Imports[i].File == result.Imports[j].File {
				return result.Imports[i].Path < result.Imports[j].Path
			}
			return result.Imports[i].File < result.Imports[j].File
		}
		return result.Imports[i].From < result.Imports[j].From
	})
	sort.Slice(result.Diagnostics, func(i, j int) bool {
		if result.Diagnostics[i].Path == result.Diagnostics[j].Path {
			return result.Diagnostics[i].Code < result.Diagnostics[j].Code
		}
		return result.Diagnostics[i].Path < result.Diagnostics[j].Path
	})
	for _, dependency := range result.Imports {
		if dependency.Resolution == "unresolved" {
			result.Coverage = incomplete(result.Coverage, "unresolved_import", "one or more imports could not be mapped to a workspace module or declared dependency")
			result.Coverage.UnresolvedCount++
		}
	}
	return result, nil
}

func discoverModules(root string, maxEntries int) ([]Module, *Workspace, []Diagnostic, error) {
	var modules []Module
	var diagnostics []Diagnostic
	var workspace *Workspace
	entryCount := 0
	workPath := filepath.Join(root, "go.work")
	if data, err := readModuleConfig(workPath); err == nil {
		work, parseErr := modfile.ParseWork("go.work", data, nil)
		if parseErr != nil {
			return nil, nil, nil, fmt.Errorf("parse go.work: %w", parseErr)
		}
		workspace = &Workspace{Modules: []string{}}
		if work.Go != nil {
			workspace.GoVersion = work.Go.Version
		}
		if len(work.Use) > maxEntries {
			return nil, nil, nil, fmt.Errorf("workspace exceeds maximum of %d module entries", maxEntries)
		}
		for _, use := range work.Use {
			moduleDir, resolveErr := safeModuleDir(root, use.Path)
			if resolveErr != nil {
				diagnostics = append(diagnostics, Diagnostic{Code: "workspace_module_outside_root", Path: "go.work", Message: resolveErr.Error()})
				continue
			}
			module, loadErr := readModule(root, moduleDir)
			if loadErr != nil {
				diagnostics = append(diagnostics, Diagnostic{Code: "workspace_module_unavailable", Path: filepath.ToSlash(filepath.Join(use.Path, "go.mod")), Message: loadErr.Error()})
				continue
			}
			modules = append(modules, module)
			workspace.Modules = append(workspace.Modules, module.Dir)
		}
		sort.Strings(workspace.Modules)
		return uniqueModules(modules), workspace, diagnostics, nil
	} else if !os.IsNotExist(err) {
		return nil, nil, nil, fmt.Errorf("read go.work: %w", err)
	}

	err := filepath.WalkDir(root, func(filename string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("discover Go modules: %w", walkErr)
		}
		entryCount++
		if entryCount > maxEntries {
			return fmt.Errorf("repository exceeds maximum of %d filesystem entries during module discovery", maxEntries)
		}
		if entry.IsDir() {
			if filename != root && excludedDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Name() != "go.mod" || entry.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		module, loadErr := readModule(root, filepath.Dir(filename))
		if loadErr != nil {
			diagnostics = append(diagnostics, Diagnostic{Code: "module_invalid", Path: filepath.ToSlash(relDir(root, filename)), Message: "go.mod could not be parsed"})
			return nil
		}
		modules = append(modules, module)
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return uniqueModules(modules), nil, diagnostics, nil
}

func readModule(root, dir string) (Module, error) {
	modPath := filepath.Join(dir, "go.mod")
	data, err := readModuleConfig(modPath)
	if err != nil {
		return Module{}, fmt.Errorf("read %s: %w", relDir(root, modPath), err)
	}
	parsed, err := modfile.ParseLax(filepath.ToSlash(relDir(root, modPath)), data, nil)
	if err != nil {
		return Module{}, fmt.Errorf("parse %s: %w", relDir(root, modPath), err)
	}
	if parsed.Module == nil || parsed.Module.Mod.Path == "" {
		return Module{}, fmt.Errorf("%s has no module directive", relDir(root, modPath))
	}
	module := Module{Path: parsed.Module.Mod.Path, Dir: relDir(root, dir)}
	if parsed.Go != nil {
		module.GoVersion = parsed.Go.Version
	}
	if parsed.Toolchain != nil {
		module.Toolchain = parsed.Toolchain.Name
	}
	for _, required := range parsed.Require {
		module.Requirements = append(module.Requirements, Requirement{Path: required.Mod.Path, Version: required.Mod.Version, Indirect: required.Indirect})
	}
	for _, replacement := range parsed.Replace {
		module.Replacements = append(module.Replacements, Replacement{
			OldPath: replacement.Old.Path, OldVersion: replacement.Old.Version,
			NewPath: replacement.New.Path, NewVersion: replacement.New.Version,
		})
	}
	sort.Slice(module.Requirements, func(i, j int) bool { return module.Requirements[i].Path < module.Requirements[j].Path })
	sort.Slice(module.Replacements, func(i, j int) bool {
		if module.Replacements[i].OldPath == module.Replacements[j].OldPath {
			return module.Replacements[i].OldVersion < module.Replacements[j].OldVersion
		}
		return module.Replacements[i].OldPath < module.Replacements[j].OldPath
	})
	return module, nil
}

func safeModuleDir(root, diskPath string) (string, error) {
	if filepath.IsAbs(diskPath) {
		return "", fmt.Errorf("workspace module path %q must be relative to the repository root", diskPath)
	}
	dir := filepath.Clean(filepath.Join(root, filepath.FromSlash(diskPath)))
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("workspace module path %q escapes the repository root", diskPath)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve workspace module path %q: %w", diskPath, err)
	}
	rel, err = filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("workspace module path %q resolves outside the repository root", diskPath)
	}
	return resolved, nil
}

func nearestModule(root, dir string, modules map[string]Module) (Module, bool) {
	for current := dir; ; current = filepath.Dir(current) {
		if module, ok := modules[current]; ok {
			return module, true
		}
		if current == root || filepath.Dir(current) == current {
			return Module{}, false
		}
	}
}

func resolveImport(item Import, modules []Module) Import {
	if !fs.ValidPath(item.Path) {
		item.Resolution = "unresolved"
		return item
	}
	bestPath := ""
	for _, module := range modules {
		if pathPrefix(item.Path, module.Path) && len(module.Path) > len(bestPath) {
			bestPath = module.Path
		}
	}
	if bestPath != "" {
		item.Resolution, item.ModulePath = "workspace", bestPath
		return item
	}
	for _, module := range modules {
		for _, requirement := range module.Requirements {
			if pathPrefix(item.Path, requirement.Path) && len(requirement.Path) > len(bestPath) {
				bestPath = requirement.Path
			}
		}
	}
	if bestPath != "" {
		item.Resolution, item.ModulePath = "external", bestPath
		return item
	}
	if filepath.IsAbs(build.Default.GOROOT) {
		stdlib := filepath.Join(build.Default.GOROOT, "src", filepath.FromSlash(item.Path))
		if info, err := os.Stat(stdlib); err == nil && info.IsDir() {
			item.Resolution = "standard_library"
			return item
		}
	}
	item.Resolution = "unresolved"
	return item
}

func pathPrefix(importPath, modulePath string) bool {
	return importPath == modulePath || strings.HasPrefix(importPath, modulePath+"/")
}

func releaseTags(version string) []string {
	major, minor := 1, 27
	if version != "" {
		version = strings.TrimPrefix(version, "go")
		if _, err := fmt.Sscanf(version, "%d.%d", &major, &minor); err != nil || major != 1 || minor < 1 {
			return append([]string(nil), build.Default.ReleaseTags...)
		}
	}
	tags := make([]string, 0, minor)
	for i := 1; i <= minor; i++ {
		tags = append(tags, fmt.Sprintf("go1.%d", i))
	}
	return tags
}

func incomplete(coverage Coverage, code, reason string) Coverage {
	if coverage.Status == "complete" || coverage.ReasonCode == "" {
		coverage.Status, coverage.ReasonCode, coverage.Reason = "partial", code, reason
	} else if coverage.ReasonCode != code {
		coverage.ReasonCode = "multiple_loader_gaps"
		coverage.Reason = "repository loading encountered multiple unresolved or unsupported conditions"
	}
	return coverage
}

func matchesExclusion(rel string, patterns []string) bool {
	for _, pattern := range patterns {
		if match, _ := path.Match(pattern, rel); match {
			return true
		}
		if strings.HasSuffix(pattern, "/...") && (rel == strings.TrimSuffix(pattern, "/...") || strings.HasPrefix(rel, strings.TrimSuffix(pattern, "/...")+"/")) {
			return true
		}
	}
	return false
}

func excludedDirectory(name string) bool {
	return name == ".git" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

func relDir(root, dir string) string {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." {
		return "."
	}
	return filepath.ToSlash(rel)
}

func uniqueModules(modules []Module) []Module {
	seen := map[string]bool{}
	result := make([]Module, 0, len(modules))
	for _, module := range modules {
		if seen[module.Dir] {
			continue
		}
		seen[module.Dir] = true
		result = append(result, module)
	}
	return result
}

func readModuleConfig(filename string) ([]byte, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("module configuration is not a regular file")
	}
	if info.Size() > maxModuleConfigSize {
		return nil, fmt.Errorf("module configuration exceeds %d bytes", maxModuleConfigSize)
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("module configuration changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxModuleConfigSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxModuleConfigSize {
		return nil, fmt.Errorf("module configuration exceeds %d bytes", maxModuleConfigSize)
	}
	return data, nil
}
