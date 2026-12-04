// Package manifest loads and validates CodePolicy Policy Manifests and their
// paired Rego modules.
package manifest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/kimata1007/codepolicy/pkg/model"
	"go.yaml.in/yaml/v4"
)

const (
	MaxManifestBytes = 1 << 20
	MaxModuleBytes   = 1 << 20
	MaxPolicies      = 1000
)

var policyIDPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]*-[0-9]{2,3}$`)
var queryPattern = regexp.MustCompile(`^data(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)

// Manifest describes one Rego query and the System Model coverage it needs.
type Manifest struct {
	ID           string        `yaml:"id"`
	Title        string        `yaml:"title"`
	Query        string        `yaml:"query"`
	ModelVersion string        `yaml:"model_version"`
	Requires     []Requirement `yaml:"requires"`
}

// Requirement identifies a model feature and scope required for a definitive
// policy result. Version 1 accepts only complete coverage as a threshold.
type Requirement struct {
	Feature  string `yaml:"feature"`
	Scope    string `yaml:"scope"`
	ScopeID  string `yaml:"scope_id,omitempty"`
	Coverage string `yaml:"coverage"`
}

// Policy combines a validated manifest with the Rego module from its paired
// file. Path fields are retained for diagnostics only.
type Policy struct {
	Manifest Manifest
	Module   string
	Path     string
}

// Decode parses one strict YAML document and validates its fields.
func Decode(data []byte) (Manifest, error) {
	if len(data) == 0 || len(data) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("manifest size must be between 1 and %d bytes", MaxManifestBytes)
	}
	var result Manifest
	if err := yaml.Load(data, &result, yaml.WithKnownFields(), yaml.WithUniqueKeys()); err != nil {
		return Manifest{}, fmt.Errorf("decode policy manifest: %w", err)
	}
	if err := Validate(result); err != nil {
		return Manifest{}, fmt.Errorf("validate policy manifest: %w", err)
	}
	return result, nil
}

// Validate checks manifest identity, query syntax, model compatibility
// metadata, and the shared feature/scope vocabulary.
func Validate(manifest Manifest) error {
	if !policyIDPattern.MatchString(manifest.ID) {
		return fmt.Errorf("invalid policy id %q", manifest.ID)
	}
	if !isTrimmedNonempty(manifest.Title) {
		return errors.New("title must be non-empty and trimmed")
	}
	if !queryPattern.MatchString(manifest.Query) {
		return fmt.Errorf("invalid Rego query %q", manifest.Query)
	}
	if !isTrimmedNonempty(manifest.ModelVersion) {
		return errors.New("model_version must be non-empty and trimmed")
	}
	if len(manifest.Requires) == 0 {
		return errors.New("requires must contain at least one coverage requirement")
	}
	seen := map[string]bool{}
	for index, requirement := range manifest.Requires {
		field := fmt.Sprintf("requires[%d]", index)
		if !model.IsCoverageFeature(requirement.Feature) {
			return fmt.Errorf("%s: unknown feature %q", field, requirement.Feature)
		}
		if !model.IsCoverageScope(requirement.Scope) {
			return fmt.Errorf("%s: unknown scope %q", field, requirement.Scope)
		}
		if requirement.Scope == "repository" && requirement.ScopeID != "" {
			return fmt.Errorf("%s: repository scope must not set scope_id", field)
		}
		if requirement.ScopeID != "" && !isTrimmedNonempty(requirement.ScopeID) {
			return fmt.Errorf("%s: scope_id must be trimmed", field)
		}
		if requirement.Coverage != "complete" {
			return fmt.Errorf("%s: unsupported coverage threshold %q", field, requirement.Coverage)
		}
		key := requirement.Feature + "\x00" + requirement.Scope + "\x00" + requirement.ScopeID
		if seen[key] {
			return fmt.Errorf("%s: duplicate feature, scope, and scope_id requirement", field)
		}
		seen[key] = true
	}
	return nil
}

// ValidateSet validates each manifest and rejects duplicate policy IDs.
func ValidateSet(manifests []Manifest) error {
	seen := map[string]bool{}
	for index, item := range manifests {
		if err := Validate(item); err != nil {
			return fmt.Errorf("manifests[%d]: %w", index, err)
		}
		if seen[item.ID] {
			return fmt.Errorf("duplicate policy id %q", item.ID)
		}
		seen[item.ID] = true
	}
	return nil
}

// LoadDirectory loads sorted *.yaml and *.yml manifests. Each manifest must
// have a sibling Rego module with the same base name.
func LoadDirectory(directory string) ([]Policy, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read policy directory: %w", err)
	}
	if len(entries) > MaxPolicies*4 {
		return nil, fmt.Errorf("policy directory has too many entries (maximum %d)", MaxPolicies*4)
	}
	var paths []string
	for _, entry := range entries {
		if !strings.HasSuffix(strings.ToLower(entry.Name()), ".yaml") && !strings.HasSuffix(strings.ToLower(entry.Name()), ".yml") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("manifest %q is not a regular file", entry.Name())
		}
		paths = append(paths, filepath.Join(directory, entry.Name()))
	}
	if len(paths) == 0 {
		return nil, errors.New("policy directory contains no YAML manifests")
	}
	if len(paths) > MaxPolicies {
		return nil, fmt.Errorf("policy directory has too many manifests (maximum %d)", MaxPolicies)
	}
	sort.Strings(paths)
	policies := make([]Policy, 0, len(paths))
	for _, path := range paths {
		data, err := readBoundedRegularFile(path, MaxManifestBytes)
		if err != nil {
			return nil, fmt.Errorf("read manifest %q: %w", filepath.Base(path), err)
		}
		item, err := Decode(data)
		if err != nil {
			return nil, fmt.Errorf("manifest %q: %w", filepath.Base(path), err)
		}
		modulePath := strings.TrimSuffix(path, filepath.Ext(path)) + ".rego"
		module, err := readBoundedRegularFile(modulePath, MaxModuleBytes)
		if err != nil {
			return nil, fmt.Errorf("policy %q module: %w", item.ID, err)
		}
		if strings.TrimSpace(string(module)) == "" {
			return nil, fmt.Errorf("policy %q module is empty", item.ID)
		}
		policies = append(policies, Policy{Manifest: item, Module: string(module), Path: path})
	}
	manifests := make([]Manifest, len(policies))
	for index := range policies {
		manifests[index] = policies[index].Manifest
	}
	if err := ValidateSet(manifests); err != nil {
		return nil, err
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Manifest.ID < policies[j].Manifest.ID })
	return policies, nil
}

// ValidateCompatibility checks that a policy targets the supplied model.
func ValidateCompatibility(manifest Manifest, system model.Model) error {
	if err := Validate(manifest); err != nil {
		return err
	}
	if manifest.ModelVersion != system.Metadata.SchemaVersion {
		return fmt.Errorf("policy %q requires System Model version %q, got %q", manifest.ID, manifest.ModelVersion, system.Metadata.SchemaVersion)
	}
	return nil
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !linkInfo.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds size limit of %d bytes", limit)
	}
	return data, nil
}

func isTrimmedNonempty(value string) bool {
	return value != "" && strings.TrimSpace(value) == value
}
