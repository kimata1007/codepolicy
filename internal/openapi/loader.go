package openapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/kimata1007/codepolicy/pkg/model"
	"go.yaml.in/yaml/v4"
)

const (
	maxDocumentBytes = 2 << 20
	maxDocuments     = 128
)

type operation struct {
	method                   string
	path                     string
	operationID              string
	requestSchemaPresent     bool
	responseSchemaPresent    bool
	requestSchema            map[string]any
	requestSchemaResolution  string
	responseSchemas          []map[string]any
	responseMediaTypes        []map[string]any
	responseSchemaResolution string
	file                     string
}

func Load(root string, metadata model.Metadata) (model.Model, bool, error) {
	result := model.Model{
		Metadata:    metadata,
		Nodes:       map[string]model.Node{},
		Evidence:    map[string]model.Evidence{},
		Edges:       []model.Edge{},
		Facts:       []model.Fact{},
		Coverage:    []model.Coverage{},
		Diagnostics: []model.Diagnostic{},
	}
	if result.Metadata.SchemaVersion == "" {
		result.Metadata.SchemaVersion = model.SchemaVersion
	}
	documents := 0
	discovered := false
	partial := false
	coverageEvidenceIDs := []string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && excludedDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			return nil
		}
		cleanName := strings.ToLower(entry.Name())
		namedOpenAPI := strings.Contains(cleanName, "openapi") || strings.Contains(cleanName, "swagger")
		if namedOpenAPI {
			discovered = true
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxDocumentBytes {
			if namedOpenAPI {
				partial = true
				coverageEvidenceIDs = append(coverageEvidenceIDs, addDiagnostic(&result, root, path, "openapi_document_too_large", "OpenAPI document exceeds the supported size limit"))
			}
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !namedOpenAPI && !looksLikeOpenAPI(data) {
			return nil
		}
		discovered = true
		raw, err := decodeDocument(data)
		if err != nil {
			if !namedOpenAPI {
				return nil
			}
			partial = true
			coverageEvidenceIDs = append(coverageEvidenceIDs, addDiagnostic(&result, root, path, "openapi_document_invalid", "OpenAPI document could not be parsed"))
			return nil
		}
		if !isOpenAPIDocument(raw) {
			if namedOpenAPI {
				partial = true
				coverageEvidenceIDs = append(coverageEvidenceIDs, addDiagnostic(&result, root, path, "openapi_document_invalid", "OpenAPI document is missing a supported version field"))
			}
			return nil
		}
		documents++
		if documents > maxDocuments {
			partial = true
			coverageEvidenceIDs = append(coverageEvidenceIDs, addDiagnostic(&result, root, path, "openapi_document_limit", "OpenAPI document count exceeds the supported limit"))
			return filepath.SkipAll
		}
		specOperations, err := extractOperations(raw, filepath.ToSlash(relativePath(root, path)))
		if err != nil {
			partial = true
			coverageEvidenceIDs = append(coverageEvidenceIDs, addDiagnostic(&result, root, path, "openapi_paths_invalid", "OpenAPI paths could not be interpreted"))
			return nil
		}
		for _, item := range specOperations {
			addOperation(&result, item)
		}
		return nil
	})
	if err != nil {
		return model.Model{}, false, fmt.Errorf("scan OpenAPI documents: %w", err)
	}
	if !discovered {
		return model.Model{}, false, nil
	}
	status, reason := "complete", "OpenAPI documents were parsed"
	if partial {
		status, reason = "partial", "one or more OpenAPI documents exceeded limits or could not be parsed"
	}
	result.Coverage = append(result.Coverage, model.Coverage{
		Feature: "api_contracts", Scope: "repository", Status: status,
		ReasonCode: "openapi_contract_scan", Reason: reason, EvidenceIDs: coverageEvidenceIDs,
	})
	result.Normalize()
	if err := result.Validate(); err != nil {
		return model.Model{}, false, fmt.Errorf("build OpenAPI contract model: %w", err)
	}
	return result, true, nil
}

func excludedDirectory(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "vendor", "dist", "build", "coverage", ".cache":
		return true
	default:
		return false
	}
}

func looksLikeOpenAPI(data []byte) bool {
	text := string(data)
	return strings.Contains(text, "openapi:") || strings.Contains(text, "swagger:") ||
		strings.Contains(text, "\"openapi\"") || strings.Contains(text, "\"swagger\"")
}

func decodeDocument(data []byte) (map[string]any, error) {
	var value any
	if err := yaml.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	return stringMap(value)
}

func stringMap(value any) (map[string]any, error) {
	switch value := value.(type) {
	case map[string]any:
		return value, nil
	case map[any]any:
		result := make(map[string]any, len(value))
		for key, item := range value {
			name, ok := key.(string)
			if !ok {
				return nil, errors.New("document key is not a string")
			}
			result[name] = normalizeValue(item)
		}
		return result, nil
	default:
		return nil, errors.New("document root is not a mapping")
	}
}

func normalizeValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		for key, item := range value {
			value[key] = normalizeValue(item)
		}
		return value
	case map[any]any:
		result := make(map[string]any, len(value))
		for key, item := range value {
			if name, ok := key.(string); ok {
				result[name] = normalizeValue(item)
			}
		}
		return result
	case []any:
		for index, item := range value {
			value[index] = normalizeValue(item)
		}
		return value
	default:
		return value
	}
}

func isOpenAPIDocument(document map[string]any) bool {
	return nonEmptyString(document["openapi"]) || nonEmptyString(document["swagger"])
}

func extractOperations(document map[string]any, file string) ([]operation, error) {
	paths, ok := asStringMap(document["paths"])
	if !ok {
		return nil, errors.New("paths is missing or invalid")
	}
	pathNames := make([]string, 0, len(paths))
	for name := range paths {
		pathNames = append(pathNames, name)
	}
	sort.Strings(pathNames)
	var result []operation
	for _, pathName := range pathNames {
		pathItem, ok := asStringMap(paths[pathName])
		if !ok || !strings.HasPrefix(pathName, "/") {
			return nil, errors.New("path item is invalid")
		}
		methodNames := make([]string, 0, len(pathItem))
		for name := range pathItem {
			if isHTTPMethod(strings.ToUpper(name)) {
				methodNames = append(methodNames, strings.ToUpper(name))
			}
		}
		sort.Strings(methodNames)
		for _, method := range methodNames {
			rawOperation, ok := asStringMap(pathItem[strings.ToLower(method)])
			if !ok {
				rawOperation, ok = asStringMap(pathItem[method])
			}
			if !ok {
				continue
			}
			requestSchema, requestResolution := extractRequestSchema(pathItem, rawOperation, document)
			responseSchemas, responseResolution := extractResponseSchemas(rawOperation, document)
			responseMediaTypes := extractResponseMediaTypes(rawOperation)
			item := operation{
				method: method, path: pathName,
				operationID:              stringValue(rawOperation["operationId"]),
				file:                     file,
				requestSchemaPresent:     hasRequestSchema(pathItem, rawOperation),
				responseSchemaPresent:    hasResponseSchema(rawOperation),
				requestSchema:            requestSchema,
				requestSchemaResolution:  requestResolution,
				responseSchemas:          responseSchemas,
				responseMediaTypes:        responseMediaTypes,
				responseSchemaResolution: responseResolution,
			}
			result = append(result, item)
		}
	}
	return result, nil
}

func hasRequestSchema(pathItem, operation map[string]any) bool {
	if hasSchemaBearingParameters(pathItem["parameters"]) || hasSchemaBearingParameters(operation["parameters"]) {
		return true
	}
	body, ok := asStringMap(operation["requestBody"])
	if !ok {
		return false
	}
	content, _ := asStringMap(body["content"])
	for _, raw := range content {
		media, _ := asStringMap(raw)
		if _, exists := media["schema"]; exists {
			return true
		}
	}
	_, ref := body["$ref"]
	return ref
}

func extractRequestSchema(pathItem, operation, document map[string]any) (map[string]any, string) {
	if hasSchemaBearingParameters(pathItem["parameters"]) || hasSchemaBearingParameters(operation["parameters"]) {
		return nil, "unsupported"
	}
	body, ok := asStringMap(operation["requestBody"])
	if !ok {
		return nil, "absent"
	}
	if _, ref := body["$ref"]; ref {
		return nil, "unresolved"
	}
	content, _ := asStringMap(body["content"])
	mediaTypes := make([]string, 0, len(content))
	for mediaType := range content {
		mediaTypes = append(mediaTypes, mediaType)
	}
	sort.Strings(mediaTypes)
	var selected map[string]any
	for _, mediaType := range mediaTypes {
		media, _ := asStringMap(content[mediaType])
		rawSchema, exists := media["schema"]
		if !exists {
			continue
		}
		if !isJSONMediaType(mediaType) {
			return nil, "unsupported"
		}
		resolved, ok := resolveSchemaReferences(rawSchema, document, map[string]bool{}, 0)
		if !ok {
			return nil, "unresolved"
		}
		normalized, supported := normalizeSchema(resolved)
		if !supported {
			return nil, "unsupported"
		}
		if selected != nil {
			return nil, "unsupported"
		}
		selected = normalized
	}
	if selected == nil {
		return nil, "absent"
	}
	return selected, "exact"
}

func extractResponseMediaTypes(operation map[string]any) []map[string]any {
	responses, ok := asStringMap(operation["responses"])
	if !ok {
		return nil
	}
	statuses := make([]string, 0, len(responses))
	for status := range responses {
		statuses = append(statuses, status)
	}
	sort.Strings(statuses)
	result := []map[string]any{}
	for _, status := range statuses {
		response, _ := asStringMap(responses[status])
		if _, ref := response["$ref"]; ref {
			continue
		}
		content, _ := asStringMap(response["content"])
		mediaTypes := make([]string, 0, len(content))
		for mediaType := range content {
			mediaTypes = append(mediaTypes, mediaType)
		}
		sort.Strings(mediaTypes)
		for _, mediaType := range mediaTypes {
			result = append(result, map[string]any{"status": status, "media_type": mediaType})
		}
	}
	return result
}

func extractResponseSchemas(operation, document map[string]any) ([]map[string]any, string) {
	responses, ok := asStringMap(operation["responses"])
	if !ok {
		return nil, "absent"
	}
	statuses := make([]string, 0, len(responses))
	for status := range responses {
		statuses = append(statuses, status)
	}
	sort.Strings(statuses)
	result := []map[string]any{}
	resolution := "exact"
	for _, status := range statuses {
		response, _ := asStringMap(responses[status])
		if _, ref := response["$ref"]; ref {
			return nil, "unresolved"
		}
		content, _ := asStringMap(response["content"])
		mediaTypes := make([]string, 0, len(content))
		for mediaType := range content {
			mediaTypes = append(mediaTypes, mediaType)
		}
		sort.Strings(mediaTypes)
		for _, mediaType := range mediaTypes {
			media, _ := asStringMap(content[mediaType])
			rawSchema, exists := media["schema"]
			if !exists {
				continue
			}
			if !isJSONMediaType(mediaType) {
				resolution = "unsupported"
				continue
			}
			resolved, ok := resolveSchemaReferences(rawSchema, document, map[string]bool{}, 0)
			if !ok {
				return nil, "unresolved"
			}
			normalized, supported := normalizeSchema(resolved)
			if !supported {
				resolution = "unsupported"
				continue
			}
			result = append(result, map[string]any{"status": status, "media_type": mediaType, "schema": normalized})
		}
	}
	if len(result) == 0 && hasResponseSchema(operation) {
		return nil, "unsupported"
	}
	return result, resolution
}

func isJSONMediaType(mediaType string) bool {
	mediaType = strings.ToLower(strings.TrimSpace(strings.Split(mediaType, ";")[0]))
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func resolveSchemaReferences(value any, document map[string]any, stack map[string]bool, depth int) (any, bool) {
	if depth > 32 {
		return nil, false
	}
	if raw, ok := asStringMap(value); ok {
		if reference, exists := raw["$ref"]; exists {
			ref, valid := reference.(string)
			if !valid || len(raw) != 1 || !strings.HasPrefix(ref, "#/") || stack[ref] {
				return nil, false
			}
			target, found := resolveJSONPointer(document, ref)
			if !found {
				return nil, false
			}
			stack[ref] = true
			resolved, ok := resolveSchemaReferences(target, document, stack, depth+1)
			delete(stack, ref)
			return resolved, ok
		}
		resolved := make(map[string]any, len(raw))
		for key, child := range raw {
			value, ok := resolveSchemaReferences(child, document, stack, depth+1)
			if !ok {
				return nil, false
			}
			resolved[key] = value
		}
		return resolved, true
	}
	if values, ok := value.([]any); ok {
		resolved := make([]any, len(values))
		for index, child := range values {
			value, ok := resolveSchemaReferences(child, document, stack, depth+1)
			if !ok {
				return nil, false
			}
			resolved[index] = value
		}
		return resolved, true
	}
	return value, true
}

func resolveJSONPointer(document map[string]any, ref string) (any, bool) {
	if ref == "#" {
		return document, true
	}
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	var current any = document
	for _, token := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch value := current.(type) {
		case map[string]any:
			var exists bool
			current, exists = value[token]
			if !exists {
				return nil, false
			}
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(value) {
				return nil, false
			}
			current = value[index]
		default:
			return nil, false
		}
	}
	return current, true
}

// normalizeSchema keeps a conservative JSON Schema subset. Unknown constraints
// remain UNKNOWN at policy evaluation time instead of being silently ignored.
func normalizeSchema(value any) (map[string]any, bool) {
	raw, ok := asStringMap(value)
	if !ok || len(raw) == 0 {
		return nil, false
	}
	for key := range raw {
		switch key {
		case "$ref", "allOf", "oneOf", "anyOf", "not", "nullable", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength", "pattern", "minItems", "maxItems", "uniqueItems", "minProperties", "maxProperties", "readOnly", "writeOnly", "discriminator":
			return nil, false
		case "type", "properties", "required", "items", "additionalProperties", "enum", "format", "title", "description", "default", "example", "examples":
		default:
			return nil, false
		}
	}
	result := map[string]any{}
	if value, exists := raw["type"]; exists {
		result["type"] = value
	}
	if properties, exists := raw["properties"]; exists {
		source, ok := asStringMap(properties)
		if !ok {
			return nil, false
		}
		names := make([]string, 0, len(source))
		for name := range source {
			names = append(names, name)
		}
		sort.Strings(names)
		normalized := make(map[string]any, len(source))
		for _, name := range names {
			property, supported := normalizeSchema(source[name])
			if !supported {
				return nil, false
			}
			normalized[name] = property
		}
		result["properties"] = normalized
		if _, hasType := result["type"]; !hasType {
			result["type"] = "object"
		}
	}
	if required, exists := raw["required"]; exists {
		items, ok := required.([]any)
		if !ok {
			return nil, false
		}
		values := make([]string, 0, len(items))
		for _, item := range items {
			value, ok := item.(string)
			if !ok {
				return nil, false
			}
			values = append(values, value)
		}
		sort.Strings(values)
		result["required"] = values
	}
	if items, exists := raw["items"]; exists {
		item, supported := normalizeSchema(items)
		if !supported {
			return nil, false
		}
		result["items"] = item
	}
	if additional, exists := raw["additionalProperties"]; exists {
		if value, ok := additional.(bool); ok {
			result["additionalProperties"] = value
		} else {
			item, supported := normalizeSchema(additional)
			if !supported {
				return nil, false
			}
			result["additionalProperties"] = item
		}
	}
	if enum, exists := raw["enum"]; exists {
		values, ok := enum.([]any)
		if !ok {
			return nil, false
		}
		result["enum"] = values
	}
	if format, exists := raw["format"]; exists {
		value, ok := format.(string)
		if !ok {
			return nil, false
		}
		result["format"] = value
	}
	return result, true
}

func hasSchemaBearingParameters(value any) bool {
	parameters, ok := value.([]any)
	if !ok {
		return false
	}
	for _, raw := range parameters {
		parameter, ok := asStringMap(raw)
		if !ok {
			continue
		}
		if _, exists := parameter["$ref"]; exists {
			return true
		}
		if _, exists := parameter["schema"]; exists {
			return true
		}
	}
	return false
}

func hasResponseSchema(operation map[string]any) bool {
	responses, ok := asStringMap(operation["responses"])
	if !ok {
		return false
	}
	for _, raw := range responses {
		response, ok := asStringMap(raw)
		if !ok {
			continue
		}
		if _, exists := response["$ref"]; exists {
			return true
		}
		content, _ := asStringMap(response["content"])
		for _, media := range content {
			if item, ok := asStringMap(media); ok {
				if _, exists := item["schema"]; exists {
					return true
				}
			}
		}
		if _, exists := response["schema"]; exists {
			return true
		}
	}
	return false
}

func addOperation(result *model.Model, item operation) {
	source := item.file + ":" + item.method + ":" + item.path
	nodeHash := sha256.Sum256([]byte(source))
	nodeID := "node:openapi:contract:sha256:" + hex.EncodeToString(nodeHash[:])
	location := &model.Location{Path: item.file, StartLine: 1, StartColumn: 1}
	attributes := map[string]map[string]any{
		"codepolicy": {
			"method": item.method, "path": item.path,
			"operation_id":               item.operationID,
			"request_schema_present":     item.requestSchemaPresent,
			"response_schema_present":    item.responseSchemaPresent,
			"schema_resolution":          "inline_subset",
			"request_schema_resolution":  item.requestSchemaResolution,
			"response_schema_resolution": item.responseSchemaResolution,
		},
	}
	if item.requestSchema != nil {
		attributes["codepolicy"]["request_schema"] = item.requestSchema
	}
	if len(item.responseSchemas) > 0 {
		attributes["codepolicy"]["response_schemas"] = item.responseSchemas
	}
	if len(item.responseMediaTypes) > 0 {
		attributes["codepolicy"]["response_media_types"] = item.responseMediaTypes
	}
	evidenceID, _ := model.StableID("evidence", "source.api_contract", "openapi.loader", source)
	result.Nodes[nodeID] = model.Node{
		ID: nodeID, Kind: "operation", Name: "api.contract", Language: "openapi",
		Location: location, Attributes: attributes, EvidenceIDs: []string{evidenceID},
	}
	result.Evidence[evidenceID] = model.Evidence{
		ID: evidenceID, Kind: "source.api_contract", Extractor: "openapi.loader",
		Location:   location,
		Attributes: map[string]map[string]any{"codepolicy": {"file": item.file, "method": item.method, "path": item.path}},
	}
	factID, _ := model.StableID("fact", "api.contract", nodeID, source)
	result.Facts = append(result.Facts, model.Fact{
		ID: factID, Kind: "api.contract", Subject: nodeID, Related: []string{},
		Provenance: "extracted", Certainty: "exact", EvidenceIDs: []string{evidenceID},
		Attributes: attributes,
	})
}

func addDiagnostic(result *model.Model, root, source, code, message string) string {
	relative := relativePath(root, source)
	location := &model.Location{Path: filepath.ToSlash(relative), StartLine: 1, StartColumn: 1}
	evidenceID, _ := model.StableID("evidence", "source.api_contract", "openapi.loader", relative, code)
	result.Evidence[evidenceID] = model.Evidence{ID: evidenceID, Kind: "source.api_contract", Extractor: "openapi.loader", Location: location}
	id, _ := model.StableID("diagnostic", code, relative)
	result.Diagnostics = append(result.Diagnostics, model.Diagnostic{
		ID: id, Severity: "warning", Code: code, Message: message,
		Feature: "api_contracts", Scope: "repository", EvidenceIDs: []string{evidenceID},
	})
	return evidenceID
}

func relativePath(root, path string) string {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.Base(path)
	}
	return relative
}

func asStringMap(value any) (map[string]any, bool) {
	normalized := normalizeValue(value)
	result, ok := normalized.(map[string]any)
	return result, ok
}

func stringValue(value any) string {
	if value, ok := value.(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func nonEmptyString(value any) bool {
	return stringValue(value) != ""
}

func isHTTPMethod(value string) bool {
	switch value {
	case "GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE":
		return true
	default:
		return false
	}
}
