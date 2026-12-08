// Package typescript converts TypeScript compiler API output into the
// language-neutral System Model.
package typescript

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	analyzer "github.com/kimata1007/codepolicy/internal/analyzer/typescript"
	loader "github.com/kimata1007/codepolicy/internal/loader/typescript"
	"github.com/kimata1007/codepolicy/pkg/model"
)

func Build(metadata model.Metadata, repository loader.Result, analysis analyzer.Analysis) (model.Model, error) {
	if metadata.SchemaVersion == "" {
		metadata.SchemaVersion = model.SchemaVersion
	}
	if metadata.SchemaVersion != model.SchemaVersion {
		return model.Model{}, fmt.Errorf("unsupported System Model schema version %q", metadata.SchemaVersion)
	}
	if metadata.Generator.Name == "" {
		metadata.Generator.Name = "codepolicy"
	}
	if metadata.Generator.Version == "" {
		metadata.Generator.Version = "0.1.0-dev"
	}
	if metadata.Repository.Root == "" {
		metadata.Repository.Root = "."
	}
	if len(metadata.Languages) == 0 {
		metadata.Languages = []string{"typescript"}
	}
	if metadata.AnalysisConditions == nil {
		metadata.AnalysisConditions = map[string]any{"typescript_compiler_api": "6.0.x", "dependency_mode": "offline"}
	}
	result := model.Model{Metadata: metadata, Nodes: map[string]model.Node{}, Edges: []model.Edge{}, Facts: []model.Fact{}, Evidence: map[string]model.Evidence{}, Coverage: []model.Coverage{}, Diagnostics: []model.Diagnostic{}}

	addNode := func(kind, name, language, key string, location *model.Location, attributes map[string]map[string]any, evidenceIDs ...string) string {
		digest := sha256.Sum256([]byte("typescript\x00" + kind + "\x00" + key))
		id := fmt.Sprintf("node:typescript:%s:sha256:%x", kind, digest)
		if attributes == nil {
			attributes = map[string]map[string]any{}
		}
		result.Nodes[id] = model.Node{ID: id, Kind: kind, Name: name, Language: language, Location: location, Attributes: attributes, EvidenceIDs: unique(evidenceIDs)}
		return id
	}
	addEvidence := func(kind, file string, line, column int) string {
		parts := []string{kind, file, fmt.Sprint(line), fmt.Sprint(column)}
		id, _ := model.StableID("evidence", parts...)
		var location *model.Location
		if file != "" && line > 0 {
			location = &model.Location{Path: file, StartLine: line, StartColumn: column}
		}
		result.Evidence[id] = model.Evidence{ID: id, Kind: kind, Extractor: "typescript.compiler_api", Location: location}
		return id
	}
	addEdge := func(kind, from, to, certainty, source string, evidenceIDs []string, attributes map[string]map[string]any) {
		id, _ := model.StableID("edge", kind, from, to, certainty, source)
		if attributes == nil {
			attributes = map[string]map[string]any{}
		}
		result.Edges = append(result.Edges, model.Edge{ID: id, Kind: kind, From: from, To: to, Provenance: "extracted", Certainty: certainty, EvidenceIDs: unique(evidenceIDs), Attributes: attributes})
	}
	packages := map[string]string{}
	files := map[string]string{}
	packageForConfig := func(config string) string {
		if id := packages[config]; id != "" {
			return id
		}
		id := addNode("package", config, "typescript", config, nil, map[string]map[string]any{"typescript": {"config": config}})
		packages[config] = id
		return id
	}
	for _, config := range repository.Configs {
		packageForConfig(config)
	}
	for _, file := range analysis.Files {
		packageID := packageForConfig(file.Config)
		evidence := addEvidence("source.file", file.Path, 1, 1)
		fileID := addNode("file", file.Path, "typescript", file.Path, &model.Location{Path: file.Path, StartLine: 1}, map[string]map[string]any{"typescript": {"config": file.Config, "line_count": file.LineCount}}, evidence)
		files[file.Path] = fileID
		addEdge("contains", packageID, fileID, "exact", file.Path, []string{evidence}, nil)
	}
	for _, declaration := range analysis.Declarations {
		parent := files[declaration.File]
		if parent == "" {
			continue
		}
		kind := declaration.Kind
		if kind != "function" && kind != "method" && kind != "interface" {
			if kind == "variable" {
				kind = "data"
			} else {
				kind = "type"
			}
		}
		evidence := addEvidence("source.declaration", declaration.File, declaration.Line, declaration.Column)
		attributes := map[string]map[string]any{"typescript": {"declaration_id": declaration.ID, "type": declaration.Type, "exported": declaration.Exported}}
		id := addNode(kind, declaration.Name, "typescript", declaration.ID, &model.Location{Path: declaration.File, StartLine: declaration.Line, StartColumn: declaration.Column}, attributes, evidence)
		addEdge("contains", parent, id, "exact", declaration.ID, []string{evidence}, nil)
	}
	for _, dependency := range analysis.Dependencies {
		from := files[dependency.From]
		if from == "" {
			continue
		}
		to := files[dependency.To]
		if to == "" {
			packageName := dependency.To
			if packageName == "" {
				packageName = "external:" + dependency.Specifier
			}
			to = addNode("package", packageName, "typescript", packageName, nil, map[string]map[string]any{"typescript": {"external": dependency.Resolution == "external", "specifier": dependency.Specifier}})
		}
		certainty := "exact"
		if dependency.Resolution == "unresolved" {
			certainty = "unknown"
		}
		evidence := addEvidence("source.import", dependency.File, dependency.Line, 1)
		addEdge("depends_on", from, to, certainty, fmt.Sprintf("%s:%d:%s", dependency.File, dependency.Line, dependency.Specifier), []string{evidence}, map[string]map[string]any{"typescript": {"specifier": dependency.Specifier, "resolution": dependency.Resolution}})
	}
	for _, diagnostic := range analysis.Diagnostics {
		evidence := addEvidence("source.diagnostic", diagnostic.Path, diagnostic.Line, 1)
		id, _ := model.StableID("diagnostic", diagnostic.Code, diagnostic.Path, fmt.Sprint(diagnostic.Line))
		result.Diagnostics = append(result.Diagnostics, model.Diagnostic{ID: id, Severity: "warning", Code: safeReason(diagnostic.Code), Message: "TypeScript compiler API reported an analysis diagnostic", Feature: "types", Scope: "repository", EvidenceIDs: []string{evidence}})
	}
	addCoverage := func(feature, status, reasonCode, reason string, unresolved int) {
		item := model.Coverage{Feature: feature, Scope: "repository", Status: status, UnresolvedCount: unresolved}
		if status != "complete" {
			item.ReasonCode, item.Reason = reasonCode, reason
		}
		result.Coverage = append(result.Coverage, item)
	}
	addCoverage("source_files", coverageStatus(repository.Coverage.Status), "loader_incomplete", "one or more TypeScript project configurations or files could not be discovered", repository.Coverage.UnresolvedCount)
	addCoverage("syntax", coverageStatus(analysis.Syntax), "syntax_incomplete", "one or more TypeScript projects could not be parsed", countDiagnostics(analysis.Diagnostics, "syntax_"))
	addCoverage("types", coverageStatus(analysis.Types), "types_incomplete", "one or more TypeScript projects contain type errors", countDiagnostics(analysis.Diagnostics, "type_"))
	addCoverage("symbols", coverageStatus(analysis.Types), "symbols_incomplete", "symbol extraction depends on available type information", countDiagnostics(analysis.Diagnostics, "type_"))
	addCoverage("dependencies", coverageStatus(analysis.DependenciesCoverage), "dependencies_incomplete", "one or more TypeScript module references could not be resolved", countUnresolved(analysis.Dependencies))
	for _, feature := range []string{"call_graph", "control_flow", "data_flow", "semantic_operations", "component_communication", "transaction_state", "resource_state", "classifications", "api_contracts", "security_flows", "privacy_flows", "reliability", "observability", "domain_constraints"} {
		addCoverage(feature, "unsupported", "not_implemented", "this TypeScript analysis feature is implemented by later analysis stages", 0)
	}
	sort.Slice(result.Edges, func(i, j int) bool { return result.Edges[i].ID < result.Edges[j].ID })
	sort.Slice(result.Coverage, func(i, j int) bool { return result.Coverage[i].Feature < result.Coverage[j].Feature })
	sort.Slice(result.Diagnostics, func(i, j int) bool { return result.Diagnostics[i].ID < result.Diagnostics[j].ID })
	result.Normalize()
	if err := result.Validate(); err != nil {
		return model.Model{}, fmt.Errorf("validate TypeScript System Model: %w", err)
	}
	return result, nil
}

func coverageStatus(value string) string {
	switch value {
	case "complete", "partial", "unsupported", "error":
		return value
	default:
		return "partial"
	}
}

func countDiagnostics(diagnostics []analyzer.Diagnostic, prefix string) int {
	count := 0
	for _, diagnostic := range diagnostics {
		if strings.HasPrefix(diagnostic.Code, prefix) {
			count++
		}
	}
	return count
}

func countUnresolved(dependencies []analyzer.Dependency) int {
	count := 0
	for _, dependency := range dependencies {
		if dependency.Resolution == "unresolved" {
			count++
		}
	}
	return count
}

func safeReason(value string) string {
	value = strings.ToLower(value)
	var builder strings.Builder
	lastUnderscore := false
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' {
			builder.WriteRune(char)
			lastUnderscore = false
		} else if !lastUnderscore && builder.Len() > 0 {
			builder.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.Trim(builder.String(), "_")
}

func unique(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
