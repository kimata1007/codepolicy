// Package typescript discovers TypeScript project configuration without
// executing project code or package-manager commands.
package typescript

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	defaultMaxEntries = 250_000
	defaultMaxConfigs = 256
	maxConfigSize     = 1 << 20
)

// Options bounds repository discovery.
type Options struct {
	Root       string
	Excludes   []string
	MaxEntries int
}

// Result contains the resolved TypeScript project configurations.
type Result struct {
	Root        string
	Configs     []string
	Diagnostics []Diagnostic
	Coverage    Coverage
}

type Diagnostic struct {
	Code string
	Path string
}

type Coverage struct {
	Status          string
	ReasonCode      string
	Reason          string
	UnresolvedCount int
}

// Load locates tsconfig.json files in root. It ignores dependency and
// generated-output directories, never follows symlinks, and does not invoke
// npm, tsc, project scripts, or generators.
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
		return Result{}, fmt.Errorf("repository root is not a directory")
	}
	if options.MaxEntries <= 0 {
		options.MaxEntries = defaultMaxEntries
	}
	for _, pattern := range options.Excludes {
		if _, err := filepath.Match(pattern, ""); err != nil {
			return Result{}, fmt.Errorf("invalid exclusion pattern %q", pattern)
		}
	}
	excluded := map[string]bool{".git": true, "node_modules": true, "dist": true, "build": true, "coverage": true}
	for _, name := range options.Excludes {
		excluded[filepath.Clean(filepath.FromSlash(name))] = true
	}
	result := Result{Root: ".", Coverage: Coverage{Status: "complete"}, Configs: []string{}, Diagnostics: []Diagnostic{}}
	entries := 0
	err = filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			result.Coverage = partial(result.Coverage, "directory_unreadable", "one or more directories could not be inspected")
			result.Coverage.UnresolvedCount++
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			if rel != "." && excluded[filepath.Clean(rel)] {
				return filepath.SkipDir
			}
			return nil
		}
		entries++
		if entries > options.MaxEntries {
			result.Coverage = partial(result.Coverage, "entry_limit", "repository discovery exceeded its entry limit")
			return fs.SkipAll
		}
		if entry.Name() != "tsconfig.json" {
			return nil
		}
		if len(result.Configs) >= defaultMaxConfigs {
			result.Coverage = partial(result.Coverage, "config_limit", "TypeScript project discovery exceeded its configuration limit")
			result.Coverage.UnresolvedCount++
			return nil
		}
		fileInfo, err := entry.Info()
		if err != nil || fileInfo.Size() > maxConfigSize {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "typescript_config_unreadable", Path: filepath.ToSlash(rel)})
			result.Coverage = partial(result.Coverage, "config_unreadable", "one or more TypeScript project configurations could not be read")
			result.Coverage.UnresolvedCount++
			return nil
		}
		result.Configs = append(result.Configs, filepath.ToSlash(rel))
		return nil
	})
	if err != nil && err != fs.SkipAll {
		return Result{}, fmt.Errorf("discover TypeScript projects: %w", err)
	}
	if len(result.Configs) == 0 {
		return Result{}, fmt.Errorf("no tsconfig.json found under repository root")
	}
	sort.Strings(result.Configs)
	return result, nil
}

func partial(current Coverage, reasonCode, reason string) Coverage {
	if current.Status == "complete" {
		current.Status, current.ReasonCode, current.Reason = "partial", reasonCode, reason
	}
	return current
}
