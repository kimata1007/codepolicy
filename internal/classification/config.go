// Package classification validates and applies project-declared classifications.
package classification

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/kimata1007/codepolicy/pkg/model"
)

const ConfigVersion = "1"
const maxConfigBytes = 1 << 20

var keyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Config contains user-declared classifications for System Model nodes.
type Config struct {
	Version         string        `json:"version"`
	Classifications []Declaration `json:"classifications"`
}

// Declaration assigns scalar classification values to exactly one selected node.
type Declaration struct {
	Selector Selector          `json:"selector"`
	Values   map[string]string `json:"values"`
}

// Selector matches nodes by the supplied exact fields. Every non-empty field
// must match; a declaration must identify exactly one node.
type Selector struct {
	ID   string `json:"id,omitempty"`
	Kind string `json:"kind,omitempty"`
	Name string `json:"name,omitempty"`
	Path string `json:"path,omitempty"`
}

// Decode parses a strict JSON classification config and rejects unknown fields
// and trailing values. JSON is used here so the classifier adds no parser
// dependency; Policy Manifest syntax is defined separately.
func Decode(data []byte) (Config, error) {
	if len(data) == 0 || len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("classification config size must be between 1 and %d bytes", maxConfigBytes)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Config{}, fmt.Errorf("decode classification config: %w", err)
	}
	var config Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("decode classification config: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return Config{}, errors.New("decode classification config: trailing JSON value")
		}
		return Config{}, fmt.Errorf("decode classification config trailing data: %w", err)
	}
	return config, nil
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = true
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

// Apply validates declarations, returns an independently owned updated model,
// and records each declaration as a fact with explicit declared provenance.
func Apply(source model.Model, config Config) (model.Model, error) {
	if config.Version != ConfigVersion {
		return model.Model{}, fmt.Errorf("unsupported classification config version %q", config.Version)
	}
	if len(config.Classifications) == 0 {
		return model.Model{}, errors.New("classification config must contain at least one classification")
	}
	raw, err := model.CanonicalJSON(source)
	if err != nil {
		return model.Model{}, fmt.Errorf("copy source model: %w", err)
	}
	result, err := model.DecodeJSON(raw)
	if err != nil {
		return model.Model{}, fmt.Errorf("copy source model: %w", err)
	}
	assigned := map[string]map[string]string{}
	for index, declaration := range config.Classifications {
		if err := validateDeclaration(declaration); err != nil {
			return model.Model{}, fmt.Errorf("classifications[%d]: %w", index, err)
		}
		target, err := selectNode(result, declaration.Selector)
		if err != nil {
			return model.Model{}, fmt.Errorf("classifications[%d]: %w", index, err)
		}
		if assigned[target.ID] == nil {
			assigned[target.ID] = map[string]string{}
		}
		values := make([]string, 0, len(declaration.Values))
		for key := range declaration.Values {
			values = append(values, key)
		}
		sort.Strings(values)
		for _, key := range values {
			value := strings.TrimSpace(declaration.Values[key])
			if previous, ok := assigned[target.ID][key]; ok && previous != value {
				return model.Model{}, fmt.Errorf("classification conflict for node %q: %s is both %q and %q", target.ID, key, previous, value)
			}
			if existing, ok := classificationValue(target, key); ok {
				existingString, isString := existing.(string)
				if !isString {
					return model.Model{}, fmt.Errorf("classification conflict for node %q: existing %s is not a string", target.ID, key)
				}
				if existingString != value {
					return model.Model{}, fmt.Errorf("classification conflict for node %q: existing %s is %q, declared %q", target.ID, key, existingString, value)
				}
			}
			assigned[target.ID][key] = value
			if err := applyValue(&result, target.ID, key, value); err != nil {
				return model.Model{}, err
			}
		}
	}
	if err := resolveComponentCommunication(&result); err != nil {
		return model.Model{}, fmt.Errorf("resolve classified component communication: %w", err)
	}
	result.Normalize()
	if err := result.Validate(); err != nil {
		return model.Model{}, fmt.Errorf("validate classified model: %w", err)
	}
	return result, nil
}

func resolveComponentCommunication(system *model.Model) error {
	requests := make([]model.Fact, 0)
	for _, fact := range system.Facts {
		if fact.Kind == "network.request" {
			requests = append(requests, fact)
		}
	}
	resolvedCount := 0
	for _, request := range requests {
		requestNode, ok := system.Nodes[request.Subject]
		if !ok {
			continue
		}
		requestAttributes := requestNode.Attributes["codepolicy"]
		destinationComponent, _ := requestAttributes["destination_component"].(string)
		if destinationComponent == "" || requestAttributes["destination_resolution"] != "exact" || requestAttributes["request_resolution"] != "exact" {
			continue
		}
		method, _ := requestAttributes["request_method"].(string)
		path, _ := requestAttributes["request_path"].(string)
		if method == "" || path == "" {
			continue
		}
		matches := make([]model.Fact, 0, 1)
		for _, route := range system.Facts {
			if route.Kind != "api.route" {
				continue
			}
			routeNode, exists := system.Nodes[route.Subject]
			if !exists {
				continue
			}
			routeAttributes := routeNode.Attributes["codepolicy"]
			routeMethod, _ := routeAttributes["method"].(string)
			routePath, _ := routeAttributes["path"].(string)
			if routeAttributes["resolution"] != "exact" || routePath != path || (routeMethod != method && routeMethod != "ANY") {
				continue
			}
			if routeComponent(system, route) == destinationComponent {
				matches = append(matches, route)
			}
		}
		if len(matches) != 1 {
			continue
		}
		route := matches[0]
		evidenceIDs := append([]string{}, request.EvidenceIDs...)
		evidenceIDs = append(evidenceIDs, route.EvidenceIDs...)
		evidenceIDs = append(evidenceIDs, classificationEvidence(system, request.Subject, "destination_component")...)
		evidenceIDs = append(evidenceIDs, classificationEvidenceForRoute(system, route)...)
		evidenceIDs = uniqueStrings(evidenceIDs)
		attributes := map[string]map[string]any{"codepolicy": {
			"resolution": "exact", "reason": "declared_destination_component",
			"destination_component": destinationComponent, "method": method, "path": path,
		}}
		id, err := model.StableID("fact", "component.communication", request.Subject, "derived", "exact", "http-contract-classified:"+request.ID)
		if err != nil {
			return err
		}
		resolved := model.Fact{ID: id, Kind: "component.communication", Subject: request.Subject,
			Related: []string{route.Subject}, Provenance: "derived", Certainty: "exact", EvidenceIDs: evidenceIDs, Attributes: attributes}
		system.Facts = removeFactsForSubject(system.Facts, "component.communication", request.Subject)
		system.Facts = append(system.Facts, resolved)
		system.Edges = removeCommunicationCandidateEdges(system, system.Edges, request.Subject)
		edgeID, err := model.StableID("edge", "references", request.Subject, route.Subject, "derived", "exact", "http-contract-classified:"+request.ID)
		if err != nil {
			return err
		}
		system.Edges = append(system.Edges, model.Edge{ID: edgeID, Kind: "references", From: request.Subject, To: route.Subject,
			Provenance: "derived", Certainty: "exact", EvidenceIDs: evidenceIDs,
			Attributes: map[string]map[string]any{"codepolicy": {"method": method, "path": path}}})
		resolvedCount++
	}
	for index := range system.Coverage {
		coverage := &system.Coverage[index]
		if coverage.Feature == "component_communication" && coverage.Scope == "repository" {
			coverage.UnresolvedCount = len(requests) - resolvedCount
		}
	}
	return nil
}

func routeComponent(system *model.Model, route model.Fact) string {
	routeNode := system.Nodes[route.Subject]
	if component, _ := routeNode.Attributes["codepolicy"]["component"].(string); component != "" {
		return component
	}
	for _, related := range route.Related {
		handler := system.Nodes[related]
		if component, _ := handler.Attributes["codepolicy"]["component"].(string); component != "" {
			return component
		}
	}
	return ""
}

func classificationEvidence(system *model.Model, nodeID, key string) []string {
	var evidenceIDs []string
	for _, fact := range system.Facts {
		if fact.Kind != "classification.declared" || fact.Subject != nodeID || fact.Attributes["codepolicy"]["key"] != key {
			continue
		}
		evidenceIDs = append(evidenceIDs, fact.EvidenceIDs...)
	}
	return evidenceIDs
}

func classificationEvidenceForRoute(system *model.Model, route model.Fact) []string {
	var evidenceIDs []string
	for _, nodeID := range append([]string{route.Subject}, route.Related...) {
		evidenceIDs = append(evidenceIDs, classificationEvidence(system, nodeID, "component")...)
	}
	return evidenceIDs
}

func uniqueStrings(values []string) []string {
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

func removeFactsForSubject(facts []model.Fact, kind, subject string) []model.Fact {
	result := facts[:0]
	for _, fact := range facts {
		if fact.Kind == kind && fact.Subject == subject {
			continue
		}
		result = append(result, fact)
	}
	return result
}

func removeCommunicationCandidateEdges(system *model.Model, edges []model.Edge, subject string) []model.Edge {
	result := edges[:0]
	for _, edge := range edges {
		target := system.Nodes[edge.To]
		if edge.Kind == "references" && edge.From == subject && target.Kind == "operation" && target.Name == "api.route" &&
			edge.Attributes["codepolicy"]["method"] != nil && edge.Attributes["codepolicy"]["path"] != nil {
			continue
		}
		result = append(result, edge)
	}
	return result
}

func validateDeclaration(declaration Declaration) error {
	selector := declaration.Selector
	if selector.ID == "" && selector.Kind == "" && selector.Name == "" && selector.Path == "" {
		return errors.New("selector must include id, kind, name, or path")
	}
	if strings.TrimSpace(selector.ID) != selector.ID || strings.TrimSpace(selector.Kind) != selector.Kind || strings.TrimSpace(selector.Name) != selector.Name || strings.TrimSpace(selector.Path) != selector.Path {
		return errors.New("selector fields must not have leading or trailing whitespace")
	}
	if selector.Kind != "" && !keyPattern.MatchString(strings.ReplaceAll(selector.Kind, ".", "_")) {
		return fmt.Errorf("invalid selector kind %q", selector.Kind)
	}
	if len(declaration.Values) == 0 {
		return errors.New("values must contain at least one classification")
	}
	for key, value := range declaration.Values {
		if !keyPattern.MatchString(key) {
			return fmt.Errorf("invalid classification key %q", key)
		}
		if value == "" || strings.TrimSpace(value) != value {
			return fmt.Errorf("classification %q must have a non-empty trimmed value", key)
		}
	}
	return nil
}

func selectNode(system model.Model, selector Selector) (model.Node, error) {
	matches := make([]model.Node, 0, 1)
	for _, node := range system.Nodes {
		if selector.ID != "" && node.ID != selector.ID || selector.Kind != "" && node.Kind != selector.Kind || selector.Name != "" && node.Name != selector.Name {
			continue
		}
		if selector.Path != "" && (node.Location == nil || node.Location.Path != selector.Path) {
			continue
		}
		matches = append(matches, node)
	}
	switch len(matches) {
	case 0:
		return model.Node{}, fmt.Errorf("selector does not match a System Model node")
	case 1:
		return matches[0], nil
	default:
		return model.Node{}, fmt.Errorf("selector matches %d System Model nodes; add fields to make it unique", len(matches))
	}
}

func classificationValue(node model.Node, key string) (any, bool) {
	attributes := node.Attributes["codepolicy"]
	value, ok := attributes[key].(string)
	if ok {
		return value, true
	}
	other, exists := attributes[key]
	return other, exists
}

func applyValue(system *model.Model, nodeID, key, value string) error {
	node := system.Nodes[nodeID]
	if node.Attributes == nil {
		node.Attributes = map[string]map[string]any{}
	}
	if node.Attributes["codepolicy"] == nil {
		node.Attributes["codepolicy"] = map[string]any{}
	}
	node.Attributes["codepolicy"][key] = value
	evidenceID, err := model.StableID("evidence", "classification", nodeID, key, value)
	if err != nil {
		return err
	}
	factID, err := model.StableID("fact", "classification.declared", nodeID, key, value)
	if err != nil {
		return err
	}
	evidence := model.Evidence{
		ID: evidenceID, Kind: "classification.declaration", Extractor: "classification.config",
		Attributes: map[string]map[string]any{"codepolicy": {"key": key, "value": value}},
	}
	system.Evidence[evidenceID] = evidence
	if !contains(node.EvidenceIDs, evidenceID) {
		node.EvidenceIDs = append(node.EvidenceIDs, evidenceID)
	}
	system.Nodes[nodeID] = node
	fact := model.Fact{
		ID: factID, Kind: "classification.declared", Subject: nodeID, Related: []string{},
		Provenance: "declared", Certainty: "exact", EvidenceIDs: []string{evidenceID},
		Attributes: map[string]map[string]any{"codepolicy": {"key": key, "value": value}},
	}
	system.Facts = appendFact(system.Facts, fact)
	return nil
}

func appendFact(facts []model.Fact, candidate model.Fact) []model.Fact {
	for _, fact := range facts {
		if fact.ID == candidate.ID {
			return facts
		}
	}
	return append(facts, candidate)
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
