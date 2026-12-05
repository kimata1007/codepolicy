// Package model defines and validates the versioned CodePolicy System Model.
package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

const SchemaVersion = "0.1"

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]+$`)
	kindPattern       = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$`)
	namespacePattern  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	languagePattern   = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	reasonPattern     = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	digestPattern     = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

var featureSet = stringSet{
	"source_files": true, "syntax": true, "types": true, "symbols": true,
	"dependencies": true, "call_graph": true, "control_flow": true,
	"data_flow": true, "semantic_operations": true, "security_configuration": true, "credential_literals": true,
	"component_communication": true, "transaction_state": true,
	"resource_state": true, "classifications": true, "api_contracts": true,
	"security_flows": true, "privacy_flows": true, "reliability": true,
	"observability": true, "domain_constraints": true,
}

var scopeSet = stringSet{
	"repository": true, "package": true, "file": true, "symbol": true,
	"component": true, "dependency_endpoints": true, "api_endpoints": true,
}

// IsCoverageFeature reports whether value is a feature understood by this
// System Model version.
func IsCoverageFeature(value string) bool { return featureSet[value] }

// IsCoverageScope reports whether value is a scope understood by this
// System Model version.
func IsCoverageScope(value string) bool { return scopeSet[value] }

var nodeKindSet = stringSet{
	"repository": true, "package": true, "file": true, "function": true,
	"method": true, "type": true, "interface": true, "field": true,
	"api": true, "component": true, "operation": true, "data": true,
	"resource": true,
}

type stringSet map[string]bool

// Model is a language-neutral snapshot used by policy evaluation.
type Model struct {
	Metadata    Metadata            `json:"metadata"`
	Nodes       map[string]Node     `json:"nodes"`
	Edges       []Edge              `json:"edges"`
	Facts       []Fact              `json:"facts"`
	Evidence    map[string]Evidence `json:"evidence"`
	Coverage    []Coverage          `json:"coverage"`
	Diagnostics []Diagnostic        `json:"diagnostics"`
}

type Metadata struct {
	SchemaVersion      string         `json:"schema_version"`
	Generator          Generator      `json:"generator"`
	Repository         Repository     `json:"repository"`
	Languages          []string       `json:"languages"`
	AnalysisConditions map[string]any `json:"analysis_conditions"`
}

type Generator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Repository struct {
	Root         string `json:"root"`
	Revision     string `json:"revision,omitempty"`
	SourceDigest string `json:"source_digest,omitempty"`
}

type Node struct {
	ID          string                    `json:"id"`
	Kind        string                    `json:"kind"`
	Name        string                    `json:"name"`
	Language    string                    `json:"language,omitempty"`
	Location    *Location                 `json:"location,omitempty"`
	Attributes  map[string]map[string]any `json:"attributes"`
	EvidenceIDs []string                  `json:"evidence_ids"`
}

type Edge struct {
	ID          string                    `json:"id"`
	Kind        string                    `json:"kind"`
	From        string                    `json:"from"`
	To          string                    `json:"to"`
	Provenance  string                    `json:"provenance"`
	Certainty   string                    `json:"certainty"`
	EvidenceIDs []string                  `json:"evidence_ids"`
	Attributes  map[string]map[string]any `json:"attributes"`
}

type Fact struct {
	ID          string                    `json:"id"`
	Kind        string                    `json:"kind"`
	Subject     string                    `json:"subject"`
	Related     []string                  `json:"related"`
	Provenance  string                    `json:"provenance"`
	Certainty   string                    `json:"certainty"`
	EvidenceIDs []string                  `json:"evidence_ids"`
	Attributes  map[string]map[string]any `json:"attributes"`
}

type Evidence struct {
	ID          string                    `json:"id"`
	Kind        string                    `json:"kind"`
	Extractor   string                    `json:"extractor"`
	Location    *Location                 `json:"location,omitempty"`
	DerivedFrom []string                  `json:"derived_from,omitempty"`
	Attributes  map[string]map[string]any `json:"attributes,omitempty"`
}

type Location struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line"`
	StartColumn int    `json:"start_column,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	EndColumn   int    `json:"end_column,omitempty"`
}

type Coverage struct {
	Feature         string   `json:"feature"`
	Scope           string   `json:"scope"`
	ScopeID         string   `json:"scope_id,omitempty"`
	Status          string   `json:"status"`
	ReasonCode      string   `json:"reason_code,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	UnresolvedCount int      `json:"unresolved_count,omitempty"`
	EvidenceIDs     []string `json:"evidence_ids,omitempty"`
}

type Diagnostic struct {
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Code        string   `json:"code"`
	Message     string   `json:"message"`
	Feature     string   `json:"feature,omitempty"`
	Scope       string   `json:"scope,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
}

// ValidationIssue identifies one invalid model field.
type ValidationIssue struct {
	Path    string
	Message string
}

// ValidationErrors contains all detected model contract violations.
type ValidationErrors []ValidationIssue

func (errs ValidationErrors) Error() string {
	parts := make([]string, 0, len(errs))
	for _, issue := range errs {
		parts = append(parts, issue.Path+": "+issue.Message)
	}
	return strings.Join(parts, "; ")
}

// Validate checks shape-level invariants that JSON Schema cannot express.
func (m Model) Validate() error {
	issues := make(ValidationErrors, 0)
	add := func(field, message string) { issues = append(issues, ValidationIssue{Path: field, Message: message}) }

	if m.Metadata.SchemaVersion != SchemaVersion {
		add("metadata.schema_version", "unsupported schema version")
	}
	if strings.TrimSpace(m.Metadata.Generator.Name) == "" {
		add("metadata.generator.name", "must not be empty")
	}
	if strings.TrimSpace(m.Metadata.Generator.Version) == "" {
		add("metadata.generator.version", "must not be empty")
	}
	if m.Metadata.Repository.Root != "." {
		add("metadata.repository.root", "must be the repository-relative root '.'")
	}
	if m.Metadata.Repository.SourceDigest != "" && !digestPattern.MatchString(m.Metadata.Repository.SourceDigest) {
		add("metadata.repository.source_digest", "must be a lowercase SHA-256 digest")
	}
	if len(m.Metadata.Languages) == 0 {
		add("metadata.languages", "must contain at least one language")
	}
	if m.Metadata.Languages == nil {
		add("metadata.languages", "must be an array, not null")
	}
	languages := make(stringSet)
	for i, language := range m.Metadata.Languages {
		if !languagePattern.MatchString(language) {
			add(fmt.Sprintf("metadata.languages[%d]", i), "invalid language identifier")
		}
		if languages[language] {
			add(fmt.Sprintf("metadata.languages[%d]", i), "duplicate language")
		}
		languages[language] = true
	}
	if m.Metadata.AnalysisConditions == nil {
		add("metadata.analysis_conditions", "must be an object, not null")
	}
	if m.Nodes == nil {
		add("nodes", "must be an object, not null")
	}
	if m.Evidence == nil {
		add("evidence", "must be an object, not null")
	}
	if m.Edges == nil {
		add("edges", "must be an array, not null")
	}
	if m.Facts == nil {
		add("facts", "must be an array, not null")
	}
	if m.Coverage == nil {
		add("coverage", "must be an array, not null")
	}
	if m.Diagnostics == nil {
		add("diagnostics", "must be an array, not null")
	}

	ids := make(map[string]string)
	register := func(id, expectedPrefix, field string) {
		if !hasIDPrefix(id, expectedPrefix) {
			add(field, "must use the "+expectedPrefix+" namespace")
			return
		}
		if ids[id] != "" {
			add(field, "ID is already used by "+ids[id])
			return
		}
		ids[id] = field
	}

	for _, key := range sortedKeys(m.Nodes) {
		node := m.Nodes[key]
		field := "nodes[" + key + "]"
		register(key, "node:", field)
		if node.ID != key {
			add(field+".id", "must equal its object key")
		}
		if !validNodeKind(node.Kind) {
			add(field+".kind", "unknown node kind")
		}
		if strings.TrimSpace(node.Name) == "" {
			add(field+".name", "must not be empty")
		}
		if node.Language != "" && !languagePattern.MatchString(node.Language) {
			add(field+".language", "invalid language identifier")
		}
		validateAttributes(node.Attributes, field+".attributes", add)
		if node.EvidenceIDs == nil {
			add(field+".evidence_ids", "must be an array, not null")
		}
		validateLocation(node.Location, field+".location", add)
	}

	for _, key := range sortedKeys(m.Evidence) {
		evidence := m.Evidence[key]
		field := "evidence[" + key + "]"
		register(key, "evidence:", field)
		if evidence.ID != key {
			add(field+".id", "must equal its object key")
		}
		validateKind(evidence.Kind, field+".kind", add)
		if strings.TrimSpace(evidence.Extractor) == "" {
			add(field+".extractor", "must not be empty")
		}
		validateLocation(evidence.Location, field+".location", add)
		if evidence.Attributes != nil {
			validateAttributes(evidence.Attributes, field+".attributes", add)
		}
	}

	for i, edge := range m.Edges {
		field := fmt.Sprintf("edges[%d]", i)
		register(edge.ID, "edge:", field+".id")
		validateKind(edge.Kind, field+".kind", add)
		if edge.Provenance != "extracted" && edge.Provenance != "declared" && edge.Provenance != "derived" {
			add(field+".provenance", "must be extracted, declared, or derived")
		}
		validateCertainty(edge.Certainty, field+".certainty", add)
		validateAttributes(edge.Attributes, field+".attributes", add)
	}

	for i, fact := range m.Facts {
		field := fmt.Sprintf("facts[%d]", i)
		register(fact.ID, "fact:", field+".id")
		validateKind(fact.Kind, field+".kind", add)
		if fact.Provenance != "extracted" && fact.Provenance != "declared" && fact.Provenance != "derived" {
			add(field+".provenance", "must be extracted, declared, or derived")
		}
		validateCertainty(fact.Certainty, field+".certainty", add)
		if fact.Related == nil {
			add(field+".related", "must be an array, not null")
		}
		validateAttributes(fact.Attributes, field+".attributes", add)
	}

	for i, diagnostic := range m.Diagnostics {
		field := fmt.Sprintf("diagnostics[%d]", i)
		register(diagnostic.ID, "diagnostic:", field+".id")
		if diagnostic.Severity != "error" && diagnostic.Severity != "warning" && diagnostic.Severity != "info" {
			add(field+".severity", "must be error, warning, or info")
		}
		if !reasonPattern.MatchString(diagnostic.Code) {
			add(field+".code", "invalid diagnostic code")
		}
		if strings.TrimSpace(diagnostic.Message) == "" {
			add(field+".message", "must not be empty")
		}
		if diagnostic.Feature != "" && !featureSet[diagnostic.Feature] {
			add(field+".feature", "unknown feature")
		}
		if diagnostic.Scope != "" && !scopeSet[diagnostic.Scope] {
			add(field+".scope", "unknown scope")
		}
	}

	coverageKeys := make(stringSet)
	for i, coverage := range m.Coverage {
		field := fmt.Sprintf("coverage[%d]", i)
		if !featureSet[coverage.Feature] {
			add(field+".feature", "unknown coverage feature")
		}
		if !scopeSet[coverage.Scope] {
			add(field+".scope", "unknown coverage scope")
		}
		if coverage.Scope == "repository" && coverage.ScopeID != "" {
			add(field+".scope_id", "repository scope must not have a scope_id")
		}
		if coverage.Scope != "repository" && coverage.ScopeID == "" {
			add(field+".scope_id", "non-repository scope requires a scope_id")
		}
		if coverage.UnresolvedCount < 0 {
			add(field+".unresolved_count", "must not be negative")
		}
		if coverage.Status != "complete" && coverage.Status != "partial" && coverage.Status != "unsupported" && coverage.Status != "error" {
			add(field+".status", "unknown coverage status")
		}
		if coverage.Status != "complete" && (!reasonPattern.MatchString(coverage.ReasonCode) || strings.TrimSpace(coverage.Reason) == "") {
			add(field, "non-complete coverage requires a reason_code and reason")
		}
		key := coverage.Feature + "\x00" + coverage.Scope + "\x00" + coverage.ScopeID
		if coverageKeys[key] {
			add(field, "duplicate feature and scope coverage")
		}
		coverageKeys[key] = true
	}

	for _, key := range sortedKeys(m.Nodes) {
		node := m.Nodes[key]
		field := "nodes[" + key + "]"
		validateNodeReferences(node.EvidenceIDs, m.Evidence, field+".evidence_ids", add)
	}
	for i, edge := range m.Edges {
		field := fmt.Sprintf("edges[%d]", i)
		if _, ok := m.Nodes[edge.From]; !ok {
			add(field+".from", "references a missing node")
		}
		if _, ok := m.Nodes[edge.To]; !ok {
			add(field+".to", "references a missing node")
		}
		validateNodeReferences(edge.EvidenceIDs, m.Evidence, field+".evidence_ids", add)
	}
	for i, fact := range m.Facts {
		field := fmt.Sprintf("facts[%d]", i)
		if _, ok := m.Nodes[fact.Subject]; !ok {
			add(field+".subject", "references a missing node")
		}
		validateNodeIDs(fact.Related, m.Nodes, field+".related", add)
		validateNodeReferences(fact.EvidenceIDs, m.Evidence, field+".evidence_ids", add)
	}
	for _, key := range sortedKeys(m.Evidence) {
		evidence := m.Evidence[key]
		validateEvidenceIDs(evidence.DerivedFrom, m.Evidence, "evidence["+key+"].derived_from", add)
	}
	for i, coverage := range m.Coverage {
		field := fmt.Sprintf("coverage[%d]", i)
		if coverage.ScopeID != "" {
			if _, ok := m.Nodes[coverage.ScopeID]; !ok {
				add(field+".scope_id", "references a missing node")
			}
		}
		validateNodeReferences(coverage.EvidenceIDs, m.Evidence, field+".evidence_ids", add)
	}
	for i, diagnostic := range m.Diagnostics {
		field := fmt.Sprintf("diagnostics[%d]", i)
		if diagnostic.Subject != "" {
			if _, ok := m.Nodes[diagnostic.Subject]; !ok {
				add(field+".subject", "references a missing node")
			}
		}
		validateNodeReferences(diagnostic.EvidenceIDs, m.Evidence, field+".evidence_ids", add)
	}

	if len(issues) != 0 {
		sort.Slice(issues, func(i, j int) bool {
			if issues[i].Path == issues[j].Path {
				return issues[i].Message < issues[j].Message
			}
			return issues[i].Path < issues[j].Path
		})
		return issues
	}
	return nil
}

// DecodeReader decodes one JSON model. maxBytes must be positive; input beyond
// that limit is rejected before decoding.
func DecodeReader(r io.Reader, maxBytes int64) (Model, error) {
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return Model{}, errors.New("maxBytes must be positive and less than MaxInt64")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return Model{}, fmt.Errorf("read model: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return Model{}, fmt.Errorf("model exceeds maximum size of %d bytes", maxBytes)
	}
	return DecodeJSON(data)
}

// DecodeJSON rejects duplicate object keys, unknown fields, trailing values,
// and models that violate the System Model contract.
func DecodeJSON(data []byte) (Model, error) {
	if err := rejectDuplicateKeys(data); err != nil {
		return Model{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var result Model
	if err := decoder.Decode(&result); err != nil {
		return Model{}, fmt.Errorf("decode model: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return Model{}, errors.New("decode model: trailing JSON value")
		}
		return Model{}, fmt.Errorf("decode model trailing data: %w", err)
	}
	if err := result.Validate(); err != nil {
		return Model{}, fmt.Errorf("validate model: %w", err)
	}
	return result, nil
}

// CanonicalJSON returns deterministic JSON without mutating the supplied model.
func CanonicalJSON(m Model) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("validate model: %w", err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode model: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var normalized Model
	if err := decoder.Decode(&normalized); err != nil {
		return nil, fmt.Errorf("copy model: %w", err)
	}
	normalized.Normalize()
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return nil, fmt.Errorf("encode canonical model: %w", err)
	}
	return append(encoded, '\n'), nil
}

// Normalize sorts model collections into stable order. It mutates the model.
func (m *Model) Normalize() {
	if m == nil {
		return
	}
	sort.Strings(m.Metadata.Languages)
	for key, node := range m.Nodes {
		sort.Strings(node.EvidenceIDs)
		m.Nodes[key] = node
	}
	for i := range m.Edges {
		sort.Strings(m.Edges[i].EvidenceIDs)
	}
	sort.Slice(m.Edges, func(i, j int) bool { return m.Edges[i].ID < m.Edges[j].ID })
	for i := range m.Facts {
		sort.Strings(m.Facts[i].Related)
		sort.Strings(m.Facts[i].EvidenceIDs)
	}
	sort.Slice(m.Facts, func(i, j int) bool { return m.Facts[i].ID < m.Facts[j].ID })
	for key, evidence := range m.Evidence {
		sort.Strings(evidence.DerivedFrom)
		m.Evidence[key] = evidence
	}
	for i := range m.Coverage {
		sort.Strings(m.Coverage[i].EvidenceIDs)
	}
	sort.Slice(m.Coverage, func(i, j int) bool {
		a, b := m.Coverage[i], m.Coverage[j]
		if a.Feature != b.Feature {
			return a.Feature < b.Feature
		}
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		return a.ScopeID < b.ScopeID
	})
	for i := range m.Diagnostics {
		sort.Strings(m.Diagnostics[i].EvidenceIDs)
	}
	sort.Slice(m.Diagnostics, func(i, j int) bool { return m.Diagnostics[i].ID < m.Diagnostics[j].ID })
}

// Merge combines analyzer outputs for the same source snapshot. Conflicting
// records with the same ID or mismatched metadata are rejected.
func Merge(models ...Model) (Model, error) {
	if len(models) == 0 {
		return Model{}, errors.New("merge requires at least one model")
	}
	for i, m := range models {
		if err := m.Validate(); err != nil {
			return Model{}, fmt.Errorf("model %d is invalid: %w", i, err)
		}
	}
	result := cloneModel(models[0])

	edges := make(map[string]Edge, len(result.Edges))
	for _, item := range result.Edges {
		edges[item.ID] = item
	}
	facts := make(map[string]Fact, len(result.Facts))
	for _, item := range result.Facts {
		facts[item.ID] = item
	}
	diagnostics := make(map[string]Diagnostic, len(result.Diagnostics))
	for _, item := range result.Diagnostics {
		diagnostics[item.ID] = item
	}
	coverage := make(map[string]Coverage, len(result.Coverage))
	for _, item := range result.Coverage {
		coverage[coverageKey(item)] = item
	}

	for modelIndex, next := range models[1:] {
		if !sameMergeMetadata(result.Metadata, next.Metadata) {
			return Model{}, fmt.Errorf("model %d has incompatible metadata", modelIndex+1)
		}
		result.Metadata.Languages = append(result.Metadata.Languages, next.Metadata.Languages...)
		for id, item := range next.Nodes {
			if old, exists := result.Nodes[id]; exists && !reflect.DeepEqual(old, item) {
				return Model{}, fmt.Errorf("conflicting node %q", id)
			}
			result.Nodes[id] = item
		}
		for id, item := range next.Evidence {
			if old, exists := result.Evidence[id]; exists && !reflect.DeepEqual(old, item) {
				return Model{}, fmt.Errorf("conflicting evidence %q", id)
			}
			result.Evidence[id] = item
		}
		for _, item := range next.Edges {
			if old, exists := edges[item.ID]; exists && !reflect.DeepEqual(old, item) {
				return Model{}, fmt.Errorf("conflicting edge %q", item.ID)
			}
			edges[item.ID] = item
		}
		for _, item := range next.Facts {
			if old, exists := facts[item.ID]; exists && !reflect.DeepEqual(old, item) {
				return Model{}, fmt.Errorf("conflicting fact %q", item.ID)
			}
			facts[item.ID] = item
		}
		for _, item := range next.Diagnostics {
			if old, exists := diagnostics[item.ID]; exists && !reflect.DeepEqual(old, item) {
				return Model{}, fmt.Errorf("conflicting diagnostic %q", item.ID)
			}
			diagnostics[item.ID] = item
		}
		for _, item := range next.Coverage {
			key := coverageKey(item)
			if old, exists := coverage[key]; exists {
				coverage[key] = mergeCoverage(old, item)
			} else {
				coverage[key] = item
			}
		}
	}

	result.Edges = mapValues(edges)
	result.Facts = mapValues(facts)
	result.Diagnostics = mapValues(diagnostics)
	result.Coverage = mapValues(coverage)
	result.Metadata.Languages = uniqueSorted(result.Metadata.Languages)
	result.Normalize()
	if err := result.Validate(); err != nil {
		return Model{}, fmt.Errorf("merged model is invalid: %w", err)
	}
	return result, nil
}

// StableID creates a deterministic non-node ID from a prefix and semantic parts.
func StableID(prefix string, parts ...string) (string, error) {
	if prefix != "edge" && prefix != "fact" && prefix != "evidence" && prefix != "diagnostic" {
		return "", fmt.Errorf("unsupported stable ID prefix %q", prefix)
	}
	hasher := sha256.New()
	for _, part := range parts {
		if _, err := fmt.Fprintf(hasher, "%d:", len(part)); err != nil {
			return "", err
		}
		if _, err := io.WriteString(hasher, part); err != nil {
			return "", err
		}
	}
	return prefix + ":sha256:" + hex.EncodeToString(hasher.Sum(nil)), nil
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := scanJSONValue(decoder, "$"); err != nil {
		return fmt.Errorf("decode model: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("decode model: trailing JSON value")
		}
		return fmt.Errorf("decode model trailing data: %w", err)
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder, valuePath string) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(stringSet)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("%s: object key is not a string", valuePath)
			}
			if seen[key] {
				return fmt.Errorf("%s: duplicate object key %q", valuePath, key)
			}
			seen[key] = true
			if err := scanJSONValue(decoder, valuePath+"."+key); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil {
			return err
		}
		if closing != json.Delim('}') {
			return fmt.Errorf("%s: unterminated object", valuePath)
		}
	case '[':
		index := 0
		for decoder.More() {
			if err := scanJSONValue(decoder, fmt.Sprintf("%s[%d]", valuePath, index)); err != nil {
				return err
			}
			index++
		}
		closing, err := decoder.Token()
		if err != nil {
			return err
		}
		if closing != json.Delim(']') {
			return fmt.Errorf("%s: unterminated array", valuePath)
		}
	default:
		return fmt.Errorf("%s: unexpected delimiter %q", valuePath, delim)
	}
	return nil
}

func validateAttributes(attributes map[string]map[string]any, field string, add func(string, string)) {
	if attributes == nil {
		add(field, "must be an object, not null")
		return
	}
	for namespace, values := range attributes {
		if !namespacePattern.MatchString(namespace) {
			add(field+"["+namespace+"]", "invalid attribute namespace")
		}
		if values == nil {
			add(field+"["+namespace+"]", "must be an object, not null")
		}
	}
}

func validateLocation(location *Location, field string, add func(string, string)) {
	if location == nil {
		return
	}
	clean := path.Clean(location.Path)
	if location.Path == "" || strings.Contains(location.Path, "\\") || strings.HasPrefix(location.Path, "/") ||
		(len(location.Path) >= 2 && location.Path[1] == ':') || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		add(field+".path", "must remain inside the repository using a relative slash-separated path")
	}
	if location.StartLine < 1 {
		add(field+".start_line", "must be positive")
	}
	if location.StartColumn < 0 || location.EndLine < 0 || location.EndColumn < 0 {
		add(field, "line and column values must not be negative")
	}
	if (location.EndLine == 0) != (location.EndColumn == 0) {
		add(field, "end_line and end_column must either both be present or both be absent")
	}
	if location.EndLine > 0 && location.EndLine < location.StartLine {
		add(field+".end_line", "must not precede start_line")
	}
	if location.EndLine == location.StartLine && location.EndColumn > 0 && location.StartColumn > 0 && location.EndColumn < location.StartColumn {
		add(field+".end_column", "must not precede start_column")
	}
}

func validateNodeReferences(references []string, evidence map[string]Evidence, field string, add func(string, string)) {
	validateIDs(references, field, add)
	for i, id := range references {
		if _, ok := evidence[id]; !ok {
			add(fmt.Sprintf("%s[%d]", field, i), "references missing evidence")
		}
	}
}

func validateNodeIDs(references []string, nodes map[string]Node, field string, add func(string, string)) {
	validateIDs(references, field, add)
	for i, id := range references {
		if _, ok := nodes[id]; !ok {
			add(fmt.Sprintf("%s[%d]", field, i), "references a missing node")
		}
	}
}

func validateEvidenceIDs(references []string, evidence map[string]Evidence, field string, add func(string, string)) {
	validateIDs(references, field, add)
	for i, id := range references {
		if _, ok := evidence[id]; !ok {
			add(fmt.Sprintf("%s[%d]", field, i), "references missing evidence")
		}
	}
}

func validateIDs(references []string, field string, add func(string, string)) {
	seen := make(stringSet)
	for i, id := range references {
		if seen[id] {
			add(fmt.Sprintf("%s[%d]", field, i), "duplicate reference")
		}
		seen[id] = true
	}
}

func validateKind(value, field string, add func(string, string)) {
	if !kindPattern.MatchString(value) {
		add(field, "invalid kind")
	}
}

func validateCertainty(value, field string, add func(string, string)) {
	if value != "exact" && value != "possible" && value != "unknown" {
		add(field, "must be exact, possible, or unknown")
	}
}

func validNodeKind(value string) bool {
	return nodeKindSet[value] || strings.HasPrefix(value, "language_specific.") && kindPattern.MatchString(value)
}

func hasIDPrefix(value, prefix string) bool {
	return strings.HasPrefix(value, prefix) && len(value) > len(prefix) && identifierPattern.MatchString(value[len(prefix):])
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sameMergeMetadata(left, right Metadata) bool {
	return left.SchemaVersion == right.SchemaVersion && left.Generator == right.Generator &&
		left.Repository == right.Repository && reflect.DeepEqual(left.AnalysisConditions, right.AnalysisConditions)
}

func coverageKey(item Coverage) string {
	return item.Feature + "\x00" + item.Scope + "\x00" + item.ScopeID
}

func mergeCoverage(left, right Coverage) Coverage {
	left.Status = mergeCoverageStatus(left.Status, right.Status)
	left.UnresolvedCount += right.UnresolvedCount
	left.EvidenceIDs = uniqueSorted(append(left.EvidenceIDs, right.EvidenceIDs...))
	if left.Status == "complete" {
		left.ReasonCode = ""
		left.Reason = ""
		return left
	}
	if left.ReasonCode == "" {
		left.ReasonCode = right.ReasonCode
	}
	if left.Reason == "" {
		left.Reason = right.Reason
	} else if right.Reason != "" && left.Reason != right.Reason {
		reasons := uniqueSorted([]string{left.Reason, right.Reason})
		left.ReasonCode = "merged_coverage"
		left.Reason = strings.Join(reasons, "; ")
	}
	return left
}

func mergeCoverageStatus(left, right string) string {
	if left == right {
		return left
	}
	if left == "error" || right == "error" {
		return "error"
	}
	if left == "partial" || right == "partial" || left == "unsupported" || right == "unsupported" {
		return "partial"
	}
	return "complete"
}

func coverageRank(status string) int {
	switch status {
	case "complete":
		return 0
	case "partial":
		return 1
	case "unsupported":
		return 2
	case "error":
		return 3
	default:
		return -1
	}
}

func uniqueSorted(values []string) []string {
	sort.Strings(values)
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

func cloneMap[V any](source map[string]V) map[string]V {
	result := make(map[string]V, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func cloneModel(source Model) Model {
	result := source
	result.Metadata.Languages = append([]string(nil), source.Metadata.Languages...)
	result.Nodes = cloneMap(source.Nodes)
	for key, node := range result.Nodes {
		node.EvidenceIDs = append([]string(nil), node.EvidenceIDs...)
		result.Nodes[key] = node
	}
	result.Evidence = cloneMap(source.Evidence)
	for key, evidence := range result.Evidence {
		evidence.DerivedFrom = append([]string(nil), evidence.DerivedFrom...)
		result.Evidence[key] = evidence
	}
	result.Edges = append([]Edge(nil), source.Edges...)
	for i := range result.Edges {
		result.Edges[i].EvidenceIDs = append([]string(nil), source.Edges[i].EvidenceIDs...)
	}
	result.Facts = append([]Fact(nil), source.Facts...)
	for i := range result.Facts {
		result.Facts[i].Related = append([]string(nil), source.Facts[i].Related...)
		result.Facts[i].EvidenceIDs = append([]string(nil), source.Facts[i].EvidenceIDs...)
	}
	result.Coverage = append([]Coverage(nil), source.Coverage...)
	for i := range result.Coverage {
		result.Coverage[i].EvidenceIDs = append([]string(nil), source.Coverage[i].EvidenceIDs...)
	}
	result.Diagnostics = append([]Diagnostic(nil), source.Diagnostics...)
	for i := range result.Diagnostics {
		result.Diagnostics[i].EvidenceIDs = append([]string(nil), source.Diagnostics[i].EvidenceIDs...)
	}
	return result
}

func mapValues[V any](values map[string]V) []V {
	keys := sortedKeys(values)
	result := make([]V, 0, len(keys))
	for _, key := range keys {
		result = append(result, values[key])
	}
	return result
}
