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
	symbols := map[string]string{}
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
		symbols[declaration.ID] = id
		addEdge("contains", parent, id, "exact", declaration.ID, []string{evidence}, nil)
	}
	for _, literal := range analysis.CredentialLiterals {
		subject := symbols[literal.Declaration]
		if subject == "" {
			continue
		}
		source := fmt.Sprintf("%s:%d:%d:credential-literal", literal.File, literal.Line, literal.Column)
		evidence := addEvidence("source.credential_literal", literal.File, literal.Line, literal.Column)
		id, _ := model.StableID("fact", "security.credential_literal", subject, source)
		result.Facts = append(result.Facts, model.Fact{
			ID:          id,
			Kind:        "security.credential_literal",
			Subject:     subject,
			Related:     []string{},
			Provenance:  "extracted",
			Certainty:   "exact",
			EvidenceIDs: []string{evidence},
			Attributes:  map[string]map[string]any{"codepolicy": {"literal_kind": "string"}},
		})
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
	for _, call := range analysis.Calls {
		caller := symbols[call.Caller]
		if caller == "" {
			continue
		}
		evidence := addEvidence("source.call", call.File, call.Line, call.Column)
		if call.ErrorHandlingResolution != "" {
			certainty := "exact"
			if call.Resolution == "possible" {
				certainty = "possible"
			} else if call.Resolution == "unknown" {
				certainty = "unknown"
			}
			source := fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Target)
			id, _ := model.StableID("fact", "error.handled", caller, source)
			result.Facts = append(result.Facts, model.Fact{ID: id, Kind: "error.handled", Subject: caller, Related: []string{}, Provenance: "extracted", Certainty: certainty, EvidenceIDs: []string{evidence}, Attributes: map[string]map[string]any{"codepolicy": {"handling": call.ErrorHandlingResolution}}})
		}
		if call.Resolution == "unknown" || call.Target == "" {
			id, _ := model.StableID("fact", "call.unresolved", caller, fmt.Sprintf("%s:%d:%d", call.File, call.Line, call.Column))
			result.Facts = append(result.Facts, model.Fact{ID: id, Kind: "call.unresolved", Subject: caller, Related: []string{}, Provenance: "extracted", Certainty: "unknown", EvidenceIDs: []string{evidence}, Attributes: map[string]map[string]any{"typescript": {"call_kind": call.Kind, "dispatch_kind": call.DispatchKind, "interface_name": call.Interface}}})
			continue
		}
		target := symbols[call.Target]
		if target == "" {
			target = addNode("function", call.Target, "typescript", call.Target, nil, map[string]map[string]any{"typescript": {"external": call.Resolution == "external"}})
		}
		certainty := "exact"
		if call.Resolution == "possible" {
			certainty = "possible"
		}
		callAttributes := map[string]any{"call_kind": call.Kind, "dispatch_kind": call.DispatchKind, "interface_name": call.Interface, "resolution": call.Resolution, "control_flow_block": call.ControlFlowBlock, "guard_resolution": call.GuardResolution, "guard_success_branch": call.GuardSuccessBranch, "result_status": call.ResultStatus}
		if call.RetryLoopResolution != "" {
			callAttributes["retry_loop_resolution"] = call.RetryLoopResolution
		}
		if call.ErrorHandlingResolution != "" {
			callAttributes["error_handling_resolution"] = call.ErrorHandlingResolution
		}
		if call.ErrorHandlerFunction != "" {
			if handlerFunction := symbols[call.ErrorHandlerFunction]; handlerFunction != "" {
				callAttributes["error_handler_function"] = handlerFunction
			}
		}
		addEdge("calls", caller, target, certainty, fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Kind), []string{evidence}, map[string]map[string]any{"typescript": callAttributes})
	}
	for _, construction := range analysis.ObjectConstructions {
		caller := symbols[construction.Caller]
		if caller == "" {
			continue
		}
		source := fmt.Sprintf("%s:%d:%d:%s:%s", construction.File, construction.Line, construction.Column, construction.Operation, construction.TypeName)
		evidence := addEvidence("source.object_construction", construction.File, construction.Line, construction.Column)
		location := &model.Location{Path: construction.File, StartLine: construction.Line, StartColumn: construction.Column}
		attributes := map[string]any{
			"operation":          construction.Operation,
			"construction_kind":  construction.Kind,
			"type_name":          construction.TypeName,
			"creator":            construction.Creator,
			"factory_target":     construction.FactoryTarget,
			"creator_owner_type": symbols[construction.CreatorOwnerTypeDeclarationID],
			"creator_static":     construction.CreatorStatic,
			"factory_owner_type": symbols[construction.FactoryOwnerTypeDeclarationID],
			"factory_static":     construction.FactoryStatic,
			"resolution":         construction.Resolution,
		}
		operationNode := addNode("operation", construction.Operation, "typescript", source, location, map[string]map[string]any{
			"codepolicy": attributes,
			"typescript": {"caller": construction.Caller, "resolution": construction.Resolution},
		}, evidence)
		addEdge("contains", caller, operationNode, construction.Resolution, "construction:"+source, []string{evidence}, nil)
		related := []string{}
		if typeNode := symbols[construction.TypeDeclarationID]; typeNode != "" {
			related = append(related, typeNode)
			addEdge("references", operationNode, typeNode, construction.Resolution, "construction-type:"+source, []string{evidence}, nil)
		}
		id, _ := model.StableID("fact", construction.Operation, operationNode, source)
		result.Facts = append(result.Facts, model.Fact{
			ID: id, Kind: construction.Operation, Subject: operationNode, Related: related,
			Provenance: "extracted", Certainty: construction.Resolution, EvidenceIDs: []string{evidence},
			Attributes: map[string]map[string]any{"codepolicy": attributes},
		})
	}
	controlFlowBlocks := make(map[string]string, len(analysis.ControlFlowBlocks))
	for _, block := range analysis.ControlFlowBlocks {
		function := symbols[block.Function]
		if function == "" {
			continue
		}
		var location *model.Location
		var evidenceIDs []string
		if block.File != "" && block.Line > 0 {
			location = &model.Location{Path: block.File, StartLine: block.Line}
			evidenceIDs = append(evidenceIDs, addEvidence("source.control_flow", block.File, block.Line, 1))
		}
		id := addNode("operation", block.Kind, "typescript", block.ID, location, map[string]map[string]any{"typescript": {"function_id": block.Function, "control_flow_kind": block.Kind, "block_id": block.ID}}, evidenceIDs...)
		controlFlowBlocks[block.ID] = id
	}
	for _, function := range analysis.ControlFlowFunctions {
		functionID := symbols[function.ID]
		entry, exit := controlFlowBlocks[function.EntryBlock], controlFlowBlocks[function.ExitBlock]
		if functionID != "" && entry != "" {
			addEdge("control_flow_entry", functionID, entry, "exact", function.ID+":entry", nil, nil)
		}
		if functionID != "" && exit != "" {
			addEdge("control_flow_exit", functionID, exit, "exact", function.ID+":exit", nil, nil)
		}
	}
	for _, edge := range analysis.ControlFlowEdges {
		from, to := controlFlowBlocks[edge.From], controlFlowBlocks[edge.To]
		if from == "" || to == "" {
			continue
		}
		edgeKind := "flows_to"
		if edge.Kind == "dominates" {
			edgeKind = "control_flow_dominates"
		}
		addEdge(edgeKind, from, to, "exact", edge.Kind+":"+edge.Condition, nil, map[string]map[string]any{"typescript": {"control_flow_kind": edge.Kind, "control_flow_condition": edge.Condition}})
	}
	dataValues := make(map[string]string, len(analysis.DataFlowValues))
	for _, value := range analysis.DataFlowValues {
		var location *model.Location
		var evidenceIDs []string
		if value.File != "" && value.Line > 0 {
			location = &model.Location{Path: value.File, StartLine: value.Line, StartColumn: value.Column}
			evidenceIDs = append(evidenceIDs, addEvidence("source.data_flow", value.File, value.Line, value.Column))
		}
		id := addNode("data", value.Name, "typescript", value.ID, location, map[string]map[string]any{"typescript": {"function_id": value.Function, "value_kind": value.Kind, "type": value.Type}}, evidenceIDs...)
		dataValues[value.ID] = id
	}
	for _, edge := range analysis.DataFlowEdges {
		from, to := dataValues[edge.From], dataValues[edge.To]
		if from == "" || to == "" {
			continue
		}
		certainty := edge.Certainty
		if certainty != "exact" && certainty != "possible" {
			certainty = "unknown"
		}
		addEdge("flows_to", from, to, certainty, edge.Kind, nil, map[string]map[string]any{"typescript": {"data_flow_kind": edge.Kind}})
	}
	type apiResponseSchema struct {
		schema           map[string]any
		resolution       string
		evidence         []string
		format           string
		formatResolution string
		errorResponses   []map[string]any
		errorResolution  string
	}
	apiResponseSchemas := map[string]apiResponseSchema{}
	for _, operation := range analysis.SemanticOperations {
		if operation.Kind != "api.response" {
			continue
		}
		schema := apiResponseSchemas[operation.Caller]
		if schema.resolution != "" {
			schema.schema = nil
			schema.resolution = "unsupported"
		} else {
			schema.schema = operation.ResponseSchema
			schema.resolution = operation.ResponseSchemaResolution
		}
		schema.evidence = append(schema.evidence, addEvidence("source.api_response_schema", operation.File, operation.Line, operation.Column))
		schema.format = "application/json"
		schema.formatResolution = "exact"
		if operation.ResponseStatusResolution == "exact" && operation.ResponseStatus >= 400 || operation.ResponseStatusResolution == "unknown" {
			statusResolution := operation.ResponseStatusResolution
			if statusResolution == "" || statusResolution == "absent" {
				statusResolution = "unknown"
			}
			responseEvidence := addEvidence("source.api_error_response", operation.File, operation.Line, operation.Column)
			schema.errorResponses = append(schema.errorResponses, map[string]any{
				"status":                     operation.ResponseStatus,
				"status_resolution":          statusResolution,
				"response_format":            "application/json",
				"response_format_resolution": "exact",
				"evidence":                   []string{responseEvidence},
			})
			if statusResolution != "exact" {
				schema.errorResolution = "unknown"
			} else if schema.errorResolution == "" {
				schema.errorResolution = "exact"
			}
		}
		apiResponseSchemas[operation.Caller] = schema
	}
	semanticOperationSites := make(map[string]bool, len(analysis.SemanticOperations))
	for _, operation := range analysis.SemanticOperations {
		caller := symbols[operation.Caller]
		if caller == "" {
			continue
		}
		site := fmt.Sprintf("%s:%d:%d:%s", operation.File, operation.Line, operation.Column, operation.Target)
		semanticOperationSites[site] = true
		evidence := addEvidence("source.operation", operation.File, operation.Line, operation.Column)
		location := &model.Location{Path: operation.File, StartLine: operation.Line, StartColumn: operation.Column}
		attributes := map[string]any{"operation": operation.Kind, "module": operation.Module, "symbol": operation.Symbol, "target": operation.Target}
		attributes["caller_function"] = caller
		if operation.Kind == "reliability.panic" {
			file := strings.ToLower(strings.ReplaceAll(operation.File, "\\", "/"))
			scope := "production"
			if strings.Contains(file, "/__tests__/") || strings.HasPrefix(file, "__tests__/") || strings.Contains(file, "/tests/") || strings.HasPrefix(file, "tests/") || strings.Contains(file, "/test/") || strings.HasPrefix(file, "test/") || strings.HasSuffix(file, ".test.ts") || strings.HasSuffix(file, ".test.tsx") || strings.HasSuffix(file, ".spec.ts") || strings.HasSuffix(file, ".spec.tsx") {
				scope = "test"
			}
			attributes["source_scope"] = scope
		}
		if operation.Kind == "retry.boundary" {
			attributes["retry_callback_resolution"] = operation.RetryCallbackResolution
			attributes["retry_limit_resolution"] = operation.RetryLimitResolution
			if callback := symbols[operation.RetryCallback]; callback != "" {
				attributes["retry_callback_function"] = callback
			}
		}
		if operation.Kind == "reliability.circuit_breaker" {
			attributes["circuit_breaker_callback_resolution"] = operation.CircuitBreakerCallbackResolution
			if callback := symbols[operation.CircuitBreakerCallback]; callback != "" {
				attributes["circuit_breaker_callback_function"] = callback
			}
		}
		if operation.CancellationResolution != "" {
			attributes["cancellation_resolution"] = operation.CancellationResolution
		}
		if strings.HasPrefix(operation.Kind, "database.") {
			attributes["table_name"] = operation.DatabaseTable
			attributes["table_resolution"] = operation.DatabaseTableResolution
			attributes["database_query_resolution"] = operation.DatabaseQueryResolution
			attributes["database_timeout_resolution"] = operation.DatabaseTimeoutResolution
			if operation.DatabaseTimeoutResolution == "exact" {
				attributes["database_timeout_ns"] = operation.DatabaseTimeoutNanos
			}
		}
		if strings.HasPrefix(operation.Kind, "transaction.") || strings.HasPrefix(operation.Kind, "database.") {
			attributes["database_handle_resolution"] = operation.DatabaseHandleResolution
			if operation.DatabaseHandle != "" {
				attributes["database_handle"] = operation.DatabaseHandle
			}
		}
		if operation.ControlFlowBlock != "" {
			attributes["control_flow_block"] = operation.ControlFlowBlock
			if block := controlFlowBlocks[operation.ControlFlowBlock]; block != "" {
				attributes["control_flow_block_id"] = block
			}
		}
		if operation.LockMode != "" {
			attributes["lock_mode"] = operation.LockMode
			attributes["lock_callback_resolution"] = operation.LockCallbackResolution
		}
		if operation.Kind == "domain.monetary_arithmetic" {
			attributes["operator"] = operation.Operator
			attributes["left_type"] = operation.LeftType
			attributes["right_type"] = operation.RightType
			attributes["result_type"] = operation.ResultType
			attributes["type_resolution"] = operation.TypeResolution
		}
		if operation.Kind == "domain.state_write" {
			attributes["owner_type"] = operation.OwnerType
			attributes["owner_type_resolution"] = operation.OwnerTypeResolution
			attributes["field"] = operation.Field
			attributes["writer"] = operation.Writer
		}
		if operation.DatabaseHandleResolution != "" {
			attributes["database_handle_id"] = operation.DatabaseHandle
			attributes["database_handle_resolution"] = operation.DatabaseHandleResolution
			attributes["database_handle_type"] = operation.DatabaseHandleType
			attributes["database_handle_type_resolution"] = operation.DatabaseHandleTypeResolution
		}
		if operation.OutcomeAttemptGuarantee != "" {
			attributes["outcome_attempt_guarantee"] = operation.OutcomeAttemptGuarantee
		}
		if operation.OutcomeAttemptResolution != "" {
			attributes["outcome_attempt_resolution"] = operation.OutcomeAttemptResolution
		}
		if operation.RollbackOnErrorResolution != "" {
			attributes["rollback_on_error_resolution"] = operation.RollbackOnErrorResolution
		}
		if operation.RollbackOnErrorGuarantee != "" {
			attributes["rollback_on_error_guarantee"] = operation.RollbackOnErrorGuarantee
		}
		if strings.HasPrefix(operation.Kind, "network.") {
			attributes["destination_resolution"] = operation.DestinationResolution
			attributes["request_resolution"] = operation.RequestResolution
			attributes["request_scheme_resolution"] = operation.RequestSchemeResolution
			attributes["request_timeout_resolution"] = operation.RequestTimeoutResolution
			if operation.RequestTimeoutResolution == "exact" {
				attributes["request_timeout_ns"] = operation.RequestTimeoutNanos
			}
			if operation.RequestScheme != "" {
				attributes["request_scheme"] = operation.RequestScheme
			}
			if operation.Destination != "" {
				attributes["destination"] = operation.Destination
			}
			if operation.RequestMethod != "" {
				attributes["request_method"] = operation.RequestMethod
			}
		}
		if operation.Kind == "reliability.timeout" {
			attributes["duration_resolution"] = operation.DurationResolution
			if operation.DurationResolution == "exact" {
				attributes["duration_ns"] = operation.DurationNanos
			}
		}
		if operation.Kind == "security.tls_certificate_verification" {
			attributes["enabled"] = operation.Enabled
			attributes["resolution"] = operation.SettingResolution
		}
		if operation.Kind == "api.route" {
			attributes["request_resolution"] = operation.RequestResolution
			if operation.RequestMethod != "" {
				attributes["method"] = operation.RequestMethod
			}
			if operation.RequestPath != "" {
				attributes["path"] = operation.RequestPath
			}
			if operation.Handler != "" {
				attributes["handler"] = operation.Handler
			}
			if operation.RequestSchemaResolution != "" {
				attributes["request_schema_resolution"] = operation.RequestSchemaResolution
				if operation.RequestSchema != nil {
					attributes["request_schema"] = operation.RequestSchema
				}
			}
			if responseSchema, ok := apiResponseSchemas[operation.Handler]; ok && responseSchema.resolution != "" {
				attributes["response_schema_resolution"] = responseSchema.resolution
				if responseSchema.schema != nil {
					attributes["response_schema"] = responseSchema.schema
				}
				attributes["response_schema_evidence"] = unique(responseSchema.evidence)
			}
			if responseSchema, ok := apiResponseSchemas[operation.Handler]; ok && responseSchema.formatResolution != "" {
				attributes["response_format_resolution"] = responseSchema.formatResolution
				if responseSchema.format != "" {
					attributes["response_format"] = responseSchema.format
				}
				attributes["response_format_evidence"] = unique(responseSchema.evidence)
			}
			if responseSchema, ok := apiResponseSchemas[operation.Handler]; ok && len(responseSchema.errorResponses) > 0 {
				attributes["error_responses"] = responseSchema.errorResponses
				attributes["error_response_resolution"] = responseSchema.errorResolution
			} else {
				attributes["error_response_resolution"] = "unknown"
			}
		}
		if operation.Kind == "api.response" {
			attributes["body_write"] = true
			attributes["response_schema_resolution"] = operation.ResponseSchemaResolution
			if operation.ResponseSchema != nil {
				attributes["response_schema"] = operation.ResponseSchema
			}
			attributes["response_format"] = "application/json"
			attributes["response_format_resolution"] = "exact"
			attributes["response_status"] = operation.ResponseStatus
			attributes["response_status_resolution"] = operation.ResponseStatusResolution
		}
		if strings.HasPrefix(operation.Kind, "file.") || operation.Kind == "resource.acquire" {
			attributes["path_resolution"] = operation.ResourceResolution
			if operation.ResourcePath != "" {
				attributes["path"] = operation.ResourcePath
			}
		}
		if operation.Kind == "resource.acquire" {
			attributes["resource_handle_resolution"] = operation.ResourceHandleResolution
			attributes["resource_release_observed"] = operation.ResourceReleaseObserved
			attributes["resource_release_guarantee"] = operation.ResourceReleaseGuarantee
		}
		operationNode := addNode("operation", operation.Kind, "typescript", operation.Kind+":"+site, location, map[string]map[string]any{
			"codepolicy": attributes,
			"typescript": {"caller": operation.Caller, "resolution": operation.Resolution},
		}, evidence)
		for _, inputValue := range operation.InputValues {
			if from := dataValues[inputValue]; from != "" {
				attributes := map[string]any{"data_flow_kind": "direct_call_argument"}
				for _, queryInput := range operation.DatabaseQueryInputs {
					if queryInput == inputValue {
						attributes["data_flow_kind"] = "sql_query_input"
						attributes["sql_query_input"] = true
						break
					}
				}
				addEdge("flows_to", from, operationNode, "exact", site+":semantic_input:"+inputValue, []string{evidence}, map[string]map[string]any{"typescript": attributes})
			}
		}
		addEdge("contains", caller, operationNode, "exact", site, []string{evidence}, nil)
		factKind := operation.Kind
		if operation.Kind == "api.route" {
			factKind = "api.route"
		}
		factID, _ := model.StableID("fact", factKind, operationNode, site)
		certainty := "exact"
		if operation.Resolution != "exact" || operation.Kind == "database.query" || (operation.Kind == "api.route" && (operation.RequestResolution != "exact" || operation.Handler == "")) ||
			(operation.Kind == "security.tls_certificate_verification" && operation.SettingResolution != "exact") ||
			(operation.Kind == "domain.monetary_arithmetic" && operation.TypeResolution != "exact") ||
			(operation.Kind == "domain.state_write" && (operation.OwnerTypeResolution != "exact" || operation.Field == "" || operation.Writer == "")) ||
			((operation.Kind == "database.write" || strings.HasPrefix(operation.Kind, "transaction.")) && operation.DatabaseHandleResolution != "exact") {
			certainty = "unknown"
		}
		related := []string{}
		if handler := symbols[operation.Handler]; handler != "" {
			related = append(related, handler)
		}
		if callback := symbols[operation.LockCallback]; callback != "" {
			related = append(related, callback)
		}
		result.Facts = append(result.Facts, model.Fact{ID: factID, Kind: factKind, Subject: operationNode, Related: related, Provenance: "extracted", Certainty: certainty, EvidenceIDs: []string{evidence}, Attributes: map[string]map[string]any{"codepolicy": attributes}})
		if target := symbols[operation.Target]; target != "" {
			addEdge("references", operationNode, target, "exact", site+":target", []string{evidence}, nil)
		}
		if callback := symbols[operation.LockCallback]; callback != "" {
			addEdge("references", operationNode, callback, "exact", site+":lock_callback", []string{evidence}, nil)
		}
	}
	transactionBegins := map[string][]string{}
	for _, fact := range result.Facts {
		if fact.Kind != "transaction.begin" {
			continue
		}
		node := result.Nodes[fact.Subject]
		attributes := node.Attributes["codepolicy"]
		handle, _ := attributes["database_handle"].(string)
		if handle == "" || attributes["database_handle_resolution"] != "exact" {
			continue
		}
		caller, _ := node.Attributes["typescript"]["caller"].(string)
		transactionBegins[caller+"\x00"+handle] = append(transactionBegins[caller+"\x00"+handle], fact.Subject)
	}
	for index := range result.Facts {
		fact := &result.Facts[index]
		if fact.Kind != "transaction.commit" && fact.Kind != "transaction.rollback" {
			continue
		}
		node := result.Nodes[fact.Subject]
		attributes := fact.Attributes["codepolicy"]
		handle, _ := attributes["database_handle"].(string)
		caller, _ := node.Attributes["typescript"]["caller"].(string)
		if handle == "" || attributes["database_handle_resolution"] != "exact" {
			continue
		}
		matches := transactionBegins[caller+"\x00"+handle]
		if len(matches) != 1 {
			continue
		}
		fact.Related = unique(append(fact.Related, matches[0]))
		for beginIndex := range result.Facts {
			begin := &result.Facts[beginIndex]
			if begin.Subject == matches[0] && begin.Kind == "transaction.begin" {
				begin.Related = unique(append(begin.Related, fact.Subject))
			}
		}
	}
	for index := range result.Facts {
		fact := &result.Facts[index]
		if fact.Kind != "database.write" {
			continue
		}
		node := result.Nodes[fact.Subject]
		attributes := fact.Attributes["codepolicy"]
		handle, _ := attributes["database_handle"].(string)
		if handle == "" || attributes["database_handle_resolution"] != "exact" {
			attributes["transaction_handle_resolution"] = "unresolved"
			continue
		}
		caller, _ := node.Attributes["typescript"]["caller"].(string)
		matches := transactionBegins[caller+"\x00"+handle]
		switch len(matches) {
		case 0:
			attributes["transaction_handle_resolution"] = "unresolved"
		case 1:
			attributes["transaction_handle_resolution"] = "exact"
			fact.Related = unique(append(fact.Related, matches[0]))
		default:
			attributes["transaction_handle_resolution"] = "ambiguous"
		}
	}
	for _, diagnostic := range analysis.Diagnostics {
		evidence := addEvidence("source.diagnostic", diagnostic.Path, diagnostic.Line, 1)
		id, _ := model.StableID("diagnostic", diagnostic.Code, diagnostic.Path, fmt.Sprint(diagnostic.Line))
		feature := diagnostic.Feature
		if feature == "" {
			feature = "types"
		}
		result.Diagnostics = append(result.Diagnostics, model.Diagnostic{ID: id, Severity: "warning", Code: safeReason(diagnostic.Code), Message: "TypeScript compiler API reported an analysis diagnostic", Feature: feature, Scope: "repository", EvidenceIDs: []string{evidence}})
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
	addCoverage("call_graph", coverageStatus(analysis.CallCoverage), "call_graph_incomplete", "one or more TypeScript call targets could not be resolved", countUnknownCalls(analysis.Calls))
	addCoverage("control_flow", coverageStatus(analysis.ControlFlowCoverage), "control_flow_incomplete", "one or more TypeScript control-flow constructs are not modeled", countDiagnosticsForFeature(analysis.Diagnostics, "control_flow"))
	addCoverage("data_flow", coverageStatus(analysis.DataFlowCoverage), "data_flow_incomplete", "TypeScript data flow covers direct values and resolved calls; aliases and path-sensitive state are unresolved", countDiagnosticsForFeature(analysis.Diagnostics, "data_flow"))
	semanticUnknown := 0
	for _, call := range analysis.Calls {
		if call.Resolution == "external" {
			site := fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Target)
			if !semanticOperationSites[site] {
				semanticUnknown++
			}
		}
	}
	for _, operation := range analysis.SemanticOperations {
		if strings.HasPrefix(operation.Kind, "network.") && (operation.DestinationResolution != "exact" || operation.RequestResolution != "exact") {
			semanticUnknown++
		}
		if operation.Kind == "reliability.timeout" && operation.DurationResolution != "exact" {
			semanticUnknown++
		}
	}
	apiRouteUnresolved := 0
	for _, operation := range analysis.SemanticOperations {
		if operation.Kind == "api.route" && (operation.RequestResolution != "exact" || operation.Handler == "") {
			apiRouteUnresolved++
		}
	}
	apiStatus := "unsupported"
	if apiRouteUnresolved > 0 || hasSemanticOperation(analysis.SemanticOperations, "api.route") {
		apiStatus = "partial"
	}
	semanticStatus, semanticReason := "complete", ""
	if semanticUnknown > 0 {
		semanticStatus, semanticReason = "partial", "one or more resolved external calls do not match the supported TypeScript operation catalog"
	}
	if hasUnknownDatabaseQuery(analysis.SemanticOperations) {
		semanticStatus, semanticReason = "partial", "database query text is dynamic or unsupported and its read/write effect is unknown"
		semanticUnknown++
	}
	addCoverage("semantic_operations", semanticStatus, "semantic_operations_partial", semanticReason, semanticUnknown)
	securityConfigurationUnknown := 0
	for _, operation := range analysis.SemanticOperations {
		if operation.Kind == "security.tls_certificate_verification" && operation.SettingResolution != "exact" {
			securityConfigurationUnknown++
		}
	}
	securityConfigurationStatus, securityConfigurationReason := "complete", ""
	if securityConfigurationUnknown > 0 {
		securityConfigurationStatus, securityConfigurationReason = "partial", "one or more supported Node TLS verification settings are dynamic"
	}
	addCoverage("security_configuration", securityConfigurationStatus, "security_configuration_partial", securityConfigurationReason, securityConfigurationUnknown)
	credentialLiteralStatus := "complete"
	if analysis.Syntax != "complete" || analysis.Types != "complete" {
		credentialLiteralStatus = "partial"
	}
	credentialLiteralUnknown := 0
	if credentialLiteralStatus != "complete" {
		credentialLiteralUnknown = 1
	}
	addCoverage("credential_literals", credentialLiteralStatus, "credential_literal_extraction_incomplete", "credential literal extraction requires complete TypeScript syntax and type analysis", credentialLiteralUnknown)
	for _, feature := range []string{"classifications", "security_flows", "privacy_flows", "domain_constraints"} {
		addCoverage(feature, "unsupported", "not_implemented", "this TypeScript analysis feature is implemented by later analysis stages", 0)
	}
	addCoverage("api_contracts", apiStatus, "api_contracts_partial", "selected Express route registrations are extracted; unresolved handlers, contracts, and other frameworks remain unsupported", apiRouteUnresolved)
	componentStatus := "unsupported"
	componentUnknown := 0
	if countSemanticKinds(analysis.SemanticOperations, "network.request") > 0 {
		componentStatus = "partial"
		componentUnknown = countNetworkRequestsWithoutDestination(analysis.SemanticOperations)
	}
	addCoverage("component_communication", componentStatus, "component_communication_partial", "selected HTTP calls and literal hostnames are extracted, but component mapping and indirect destinations remain unresolved", componentUnknown)
	transactionStatus := "unsupported"
	transactionCount := countSemanticKinds(analysis.SemanticOperations, "transaction.begin") + countSemanticKinds(analysis.SemanticOperations, "transaction.commit") + countSemanticKinds(analysis.SemanticOperations, "transaction.rollback")
	databaseWriteCount := countSemanticKinds(analysis.SemanticOperations, "database.write")
	if transactionCount > 0 || databaseWriteCount > 0 {
		transactionStatus = "partial"
	}
	addCoverage("transaction_state", transactionStatus, "transaction_state_partial", "selected SQL operations and direct receiver identity are extracted within one function; aliases across calls and path completion remain unresolved", countUnresolvedTransactionHandles(analysis.SemanticOperations))
	resourceStatus := "unsupported"
	resourceCount := countSemanticKinds(analysis.SemanticOperations, "resource.acquire")
	if resourceCount > 0 {
		resourceStatus = "partial"
	}
	addCoverage("resource_state", resourceStatus, "resource_state_partial", "selected direct resource handles are paired within one function; aliases and cross-function ownership remain unresolved", countUnresolvedResourceReleases(analysis.SemanticOperations))
	reliabilityStatus := "unsupported"
	reliabilityCount := countSemanticKinds(analysis.SemanticOperations, "reliability.timeout")
	if reliabilityCount > 0 {
		reliabilityStatus = "partial"
	}
	addCoverage("reliability", reliabilityStatus, "reliability_partial", "literal AbortSignal.timeout, p-retry, and async-retry operations are extracted; dynamic timeout propagation, custom retry loops, and runtime behavior remain unresolved", countTimeoutsWithoutDuration(analysis.SemanticOperations))
	observabilityStatus := "unsupported"
	if countSemanticKinds(analysis.SemanticOperations, "observability.trace") > 0 {
		observabilityStatus = "partial"
	}
	addCoverage("observability", observabilityStatus, "observability_partial", "selected OpenTelemetry span operations are extracted; trace context propagation and metrics are not analyzed", 0)
	sort.Slice(result.Edges, func(i, j int) bool { return result.Edges[i].ID < result.Edges[j].ID })
	sort.Slice(result.Coverage, func(i, j int) bool { return result.Coverage[i].Feature < result.Coverage[j].Feature })
	sort.Slice(result.Diagnostics, func(i, j int) bool { return result.Diagnostics[i].ID < result.Diagnostics[j].ID })
	result.Normalize()
	if err := result.Validate(); err != nil {
		return model.Model{}, fmt.Errorf("validate TypeScript System Model: %w", err)
	}
	return result, nil
}

func hasUnknownDatabaseQuery(operations []analyzer.SemanticOperation) bool {
	for _, operation := range operations {
		if operation.Kind == "database.query" {
			return true
		}
	}
	return false
}

func hasSemanticOperation(operations []analyzer.SemanticOperation, kind string) bool {
	for _, operation := range operations {
		if operation.Kind == kind {
			return true
		}
	}
	return false
}

func countSemanticKinds(operations []analyzer.SemanticOperation, kind string) int {
	count := 0
	for _, operation := range operations {
		if operation.Kind == kind {
			count++
		}
	}
	return count
}

func countUnresolvedTransactionHandles(operations []analyzer.SemanticOperation) int {
	beginCounts := make(map[string]int)
	unresolved := 0
	for _, operation := range operations {
		if !strings.HasPrefix(operation.Kind, "transaction.") {
			continue
		}
		if operation.DatabaseHandleResolution != "exact" || operation.DatabaseHandle == "" {
			unresolved++
			continue
		}
		if operation.Kind == "transaction.begin" {
			beginCounts[operation.Caller+"\x00"+operation.DatabaseHandle]++
		}
	}
	for _, operation := range operations {
		if operation.Kind != "database.write" {
			continue
		}
		key := operation.Caller + "\x00" + operation.DatabaseHandle
		if operation.DatabaseHandleResolution != "exact" || operation.DatabaseHandle == "" || beginCounts[key] != 1 {
			unresolved++
		}
	}
	return unresolved
}

func countUnresolvedResourceReleases(operations []analyzer.SemanticOperation) int {
	count := 0
	for _, operation := range operations {
		if operation.Kind == "resource.acquire" && operation.ResourceReleaseGuarantee != "all_exit_paths" {
			count++
		}
	}
	return count
}

func countNetworkRequestsWithoutDestination(operations []analyzer.SemanticOperation) int {
	count := 0
	for _, operation := range operations {
		if operation.Kind == "network.request" && operation.DestinationResolution != "exact" {
			count++
		}
	}
	return count
}

func countTimeoutsWithoutDuration(operations []analyzer.SemanticOperation) int {
	count := 0
	for _, operation := range operations {
		if operation.Kind == "reliability.timeout" && operation.DurationResolution != "exact" {
			count++
		}
	}
	return count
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

func countUnknownCalls(calls []analyzer.Call) int {
	count := 0
	for _, call := range calls {
		if call.Resolution == "unknown" {
			count++
		}
	}
	return count
}

func countDiagnosticsForFeature(diagnostics []analyzer.Diagnostic, feature string) int {
	count := 0
	for _, diagnostic := range diagnostics {
		if diagnostic.Feature == feature {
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
