// Package golang converts Go loader and analyzer output into the public,
// language-neutral System Model.
package golang

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	goanalyzer "github.com/kimata1007/codepolicy/internal/analyzer/golang"
	goloader "github.com/kimata1007/codepolicy/internal/loader/golang"
	gosemantic "github.com/kimata1007/codepolicy/internal/semantic/golang"
	"github.com/kimata1007/codepolicy/pkg/model"
)

type databaseWriteOperation struct {
	node, ssaID, receiverValueID, receiverType string
}

type handleOperationNode struct {
	kind     string
	ssaID    string
	node     string
	mode     string
	callKind string
}

// Build combines repository, syntax, type, dependency, and call-graph results.
// Features without an implementation are explicitly marked unsupported.
func Build(metadata model.Metadata, repository goloader.Result, analysis goanalyzer.Analysis, calls goanalyzer.CallGraph) (model.Model, error) {
	controlFlow := goanalyzer.BuildControlFlow(analysis, calls)
	dataFlow := goanalyzer.BuildDataFlow(analysis, calls)
	if metadata.SchemaVersion == "" {
		metadata.SchemaVersion = model.SchemaVersion
	} else if metadata.SchemaVersion != model.SchemaVersion {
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
		metadata.Languages = []string{"go"}
	} else if !contains(metadata.Languages, "go") {
		metadata.Languages = append(metadata.Languages, "go")
	}
	if metadata.AnalysisConditions == nil {
		metadata.AnalysisConditions = map[string]any{
			"goos":       repository.Conditions.GOOS,
			"goarch":     repository.Conditions.GOARCH,
			"go_version": repository.Conditions.GoVersion,
			"build_tags": append([]string(nil), repository.Conditions.BuildTags...),
		}
	}

	result := model.Model{
		Metadata:    metadata,
		Nodes:       map[string]model.Node{},
		Edges:       []model.Edge{},
		Facts:       []model.Fact{},
		Evidence:    map[string]model.Evidence{},
		Coverage:    []model.Coverage{},
		Diagnostics: []model.Diagnostic{},
	}
	packageIDs := map[string]string{}
	symbolIDs := map[string]string{}
	fileIDs := map[string]string{}

	addNodeWithKey := func(kind, name, key string, location *model.Location, attributes map[string]map[string]any, evidenceIDs ...string) string {
		id := nodeID(kind, key)
		if _, exists := result.Nodes[id]; exists {
			return id
		}
		if attributes == nil {
			attributes = map[string]map[string]any{}
		}
		if evidenceIDs == nil {
			evidenceIDs = []string{}
		}
		result.Nodes[id] = model.Node{
			ID: id, Kind: kind, Name: name, Language: "go", Location: location,
			Attributes: attributes, EvidenceIDs: unique(evidenceIDs),
		}
		return id
	}
	addNode := func(kind, name string, location *model.Location, attributes map[string]map[string]any, evidenceIDs ...string) string {
		return addNodeWithKey(kind, name, name, location, attributes, evidenceIDs...)
	}
	addEvidence := func(kind, extractor, file string, line, column int) string {
		location := (*model.Location)(nil)
		parts := []string{kind, extractor, file}
		if file != "" && line > 0 {
			location = &model.Location{Path: file, StartLine: line, StartColumn: column}
			parts = append(parts, fmt.Sprint(line), fmt.Sprint(column))
		}
		id, _ := model.StableID("evidence", parts...)
		if _, exists := result.Evidence[id]; !exists {
			result.Evidence[id] = model.Evidence{ID: id, Kind: kind, Extractor: extractor, Location: location}
		}
		return id
	}
	addEdge := func(kind, from, to, provenance, certainty, source string, evidenceIDs []string, attributes map[string]map[string]any) {
		if attributes == nil {
			attributes = map[string]map[string]any{}
		}
		id, _ := model.StableID("edge", kind, from, to, provenance, certainty, source)
		result.Edges = append(result.Edges, model.Edge{
			ID: id, Kind: kind, From: from, To: to, Provenance: provenance,
			Certainty: certainty, EvidenceIDs: unique(evidenceIDs), Attributes: attributes,
		})
	}
	addFact := func(kind, subject, provenance, certainty, source string, evidenceIDs []string, attributes map[string]map[string]any) {
		id, _ := model.StableID("fact", kind, subject, provenance, certainty, source)
		result.Facts = append(result.Facts, model.Fact{
			ID: id, Kind: kind, Subject: subject, Related: []string{}, Provenance: provenance,
			Certainty: certainty, EvidenceIDs: unique(evidenceIDs), Attributes: attributes,
		})
	}
	addRelatedFact := func(kind, subject, provenance, certainty, source string, related, evidenceIDs []string, attributes map[string]map[string]any) {
		id, _ := model.StableID("fact", kind, subject, provenance, certainty, source)
		result.Facts = append(result.Facts, model.Fact{
			ID: id, Kind: kind, Subject: subject, Related: unique(related), Provenance: provenance,
			Certainty: certainty, EvidenceIDs: unique(evidenceIDs), Attributes: attributes,
		})
	}

	for _, pkg := range repository.Packages {
		packageIDs[pkg.ImportPath] = addNode("package", pkg.ImportPath, nil, map[string]map[string]any{
			"go": {"dir": pkg.Dir, "import_path": pkg.ImportPath},
		})
	}
	for _, pkg := range analysis.Packages {
		if packageIDs[pkg.ImportPath] == "" {
			packageIDs[pkg.ImportPath] = addNode("package", pkg.ImportPath, nil, map[string]map[string]any{
				"go": {"import_path": pkg.ImportPath},
			})
		}
	}
	for _, file := range repository.Files {
		fileIDs[file.Path] = addNode("file", file.Path, &model.Location{Path: file.Path, StartLine: 1}, map[string]map[string]any{
			"go": {"package": file.Package, "test": file.Test},
		})
		if packageID := packageIDs[file.Package]; packageID != "" {
			addEdge("contains", packageID, fileIDs[file.Path], "extracted", "exact", "file:"+file.Path, nil, nil)
		}
	}
	for _, pkg := range analysis.Packages {
		packageID := packageIDs[pkg.ImportPath]
		for _, declaration := range pkg.Declarations {
			kind := declarationKind(declaration.Kind)
			location := &model.Location{Path: declaration.File, StartLine: declaration.Line}
			evidenceID := addEvidence("source.declaration", "go.analyzer", declaration.File, declaration.Line, 0)
			attributes := map[string]map[string]any{"go": {"declaration_id": declaration.ID, "type": declaration.Type, "package_import_path": pkg.ImportPath}}
			node := addNodeWithKey(kind, declaration.Name, pkg.ImportPath+":"+declaration.ID, location, attributes, evidenceID)
			symbolIDs[declaration.ID] = node
			addEdge("contains", packageID, node, "extracted", "exact", declaration.ID, []string{evidenceID}, nil)
		}
	}

	for _, dependency := range analysis.Dependencies {
		from := packageIDs[dependency.From]
		if from == "" {
			continue
		}
		to := packageIDs[dependency.To]
		if to == "" {
			to = addNode("package", dependency.To, nil, map[string]map[string]any{
				"go": {"import_path": dependency.To, "external": true},
			})
			packageIDs[dependency.To] = to
		}
		certainty := "exact"
		if dependency.Resolution == "unresolved" {
			certainty = "unknown"
		}
		var evidenceIDs []string
		hops := make([]any, 0, len(dependency.Hops))
		for _, hop := range dependency.Hops {
			evidenceIDs = append(evidenceIDs, addEvidence("source.import", "go.analyzer", hop.File, hop.Line, 0))
			hops = append(hops, map[string]any{"from": hop.From, "to": hop.To, "file": hop.File, "line": hop.Line})
		}
		if len(evidenceIDs) == 0 {
			evidenceIDs = append(evidenceIDs, addEvidence("source.import", "go.analyzer", dependency.File, dependency.Line, 0))
		}
		addEdge("depends_on", from, to, "extracted", certainty,
			fmt.Sprintf("%t:%s:%s:%d:%s", dependency.Direct, strings.Join(dependency.Path, "\x00"), dependency.File, dependency.Line, dependency.To), evidenceIDs,
			map[string]map[string]any{"go": {"direct": dependency.Direct, "path": dependency.Path, "resolution": dependency.Resolution, "hops": hops}})
	}

	for _, call := range calls.Calls {
		caller := symbolIDs[call.Caller]
		if caller == "" {
			caller = addNode("function", call.Caller, nil, map[string]map[string]any{"go": {"synthetic": true}})
			symbolIDs[call.Caller] = caller
		}
		evidenceID := addEvidence("source.call", "go.callgraph", call.File, call.Line, call.Column)
		if call.ErrorHandlingResolution != "" {
			handlingCertainty := "exact"
			if call.ErrorHandlingResolution == "unknown" {
				handlingCertainty = "unknown"
			}
			addFact("error.handled", caller, "extracted", handlingCertainty,
				fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Target), []string{evidenceID},
				map[string]map[string]any{"codepolicy": {"handling": call.ErrorHandlingResolution}})
		}
		if call.Resolution == "unknown" || call.Target == "" {
			addFact("call.unresolved", caller, "extracted", "unknown",
				fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Kind), []string{evidenceID},
				map[string]map[string]any{"go": {"call_kind": call.Kind}})
			continue
		}
		target := symbolIDs[call.Target]
		if target == "" {
			target = addNode("function", call.Target, nil, map[string]map[string]any{"go": {"external": call.Resolution == "external"}})
			symbolIDs[call.Target] = target
		}
		certainty := "exact"
		if call.Resolution == "possible" {
			certainty = "possible"
		}
		callAttributes := map[string]any{"call_kind": call.Kind, "resolution": call.Resolution}
		if call.Interface != "" {
			callAttributes["interface"] = call.Interface
		}
		if call.SSAOperationID != "" {
			callAttributes["ssa_operation_id"] = call.SSAOperationID
		}
		if call.RetryLoopResolution != "" {
			callAttributes["retry_loop_resolution"] = call.RetryLoopResolution
		}
		if call.ErrorHandlingResolution != "" {
			callAttributes["error_handling_resolution"] = call.ErrorHandlingResolution
		}
		addEdge("calls", caller, target, "extracted", certainty,
			fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Kind), []string{evidenceID},
			map[string]map[string]any{"go": callAttributes})
	}

	semanticOperations := gosemantic.Extract(calls.Calls)
	var handleOperationNodes []handleOperationNode
	var databaseWriteOperations []databaseWriteOperation
	semanticOperationNodesBySSAID := make(map[string]string)
	databaseQueryValuesBySSAOperation := make(map[string]string)
	databaseQueryOperationNodesBySSAID := make(map[string]string)
	databaseQueryInputEdges := make(map[string]struct{})
	type outboundRequest struct {
		node, source, method, path, resolution, evidenceID string
	}
	var outboundRequests []outboundRequest
	for _, operation := range semanticOperations {
		caller := symbolIDs[operation.Caller]
		if caller == "" {
			continue
		}
		target := symbolIDs[operation.Target]
		source := fmt.Sprintf("%s:%d:%d:%s", operation.File, operation.Line, operation.Column, operation.Target)
		evidenceID := addEvidence("source.operation", "go.semantic", operation.File, operation.Line, operation.Column)
		location := (*model.Location)(nil)
		if operation.File != "" && operation.Line > 0 {
			location = &model.Location{Path: operation.File, StartLine: operation.Line, StartColumn: operation.Column}
		}
		codepolicyAttributes := map[string]any{"operation": operation.Kind, "package": operation.Package, "symbol": operation.Symbol, "target": operation.Target}
		codepolicyAttributes["caller_function"] = caller
		if operation.Kind == "reliability.panic" {
			scope := "production"
			if strings.HasSuffix(operation.File, "_test.go") {
				scope = "test"
			}
			codepolicyAttributes["source_scope"] = scope
		}
		if operation.CancellationResolution != "" {
			codepolicyAttributes["cancellation_resolution"] = operation.CancellationResolution
		}
		if operation.Kind == "retry.boundary" {
			codepolicyAttributes["retry_callback_resolution"] = operation.RetryCallbackResolution
			codepolicyAttributes["retry_limit_resolution"] = operation.RetryLimitResolution
			callback := symbolIDs[operation.RetryCallback]
			if callback == "" && operation.RetryCallback != "" {
				callback = addNode("function", operation.RetryCallback, nil, map[string]map[string]any{"go": {"synthetic": true}})
				symbolIDs[operation.RetryCallback] = callback
			}
			if callback != "" {
				codepolicyAttributes["retry_callback_function"] = callback
			}
		}
		if operation.Kind == "reliability.circuit_breaker" {
			codepolicyAttributes["circuit_breaker_callback_resolution"] = operation.CircuitBreakerCallbackResolution
			callback := symbolIDs[operation.CircuitBreakerCallback]
			if callback == "" && operation.CircuitBreakerCallback != "" {
				callback = addNode("function", operation.CircuitBreakerCallback, nil, map[string]map[string]any{"go": {"synthetic": true}})
				symbolIDs[operation.CircuitBreakerCallback] = callback
			}
			if callback != "" {
				codepolicyAttributes["circuit_breaker_callback_function"] = callback
			}
		}
		if operation.SSAOperationID != "" {
			codepolicyAttributes["ssa_operation_id"] = operation.SSAOperationID
		}
		if operation.SSAReceiverValueID != "" {
			codepolicyAttributes["ssa_receiver_value_id"] = operation.SSAReceiverValueID
		}
		if operation.SSAReceiverType != "" {
			codepolicyAttributes["ssa_receiver_type"] = operation.SSAReceiverType
		}
		if strings.HasPrefix(operation.Kind, "network.") {
			codepolicyAttributes["destination_resolution"] = operation.DestinationResolution
			if operation.Destination != "" {
				codepolicyAttributes["destination"] = operation.Destination
			}
			if operation.Kind == "network.request" {
				codepolicyAttributes["request_resolution"] = operation.RequestResolution
				codepolicyAttributes["request_timeout_resolution"] = operation.RequestTimeoutResolution
				if operation.RequestTimeoutResolution == "exact" {
					codepolicyAttributes["request_timeout_ns"] = operation.RequestTimeoutNanos
				}
				if operation.RequestMethod != "" {
					codepolicyAttributes["request_method"] = operation.RequestMethod
				}
				if operation.RequestPath != "" {
					codepolicyAttributes["request_path"] = operation.RequestPath
				}
				codepolicyAttributes["request_scheme_resolution"] = operation.RequestSchemeResolution
				if operation.RequestScheme != "" {
					codepolicyAttributes["request_scheme"] = operation.RequestScheme
				}
			}
		}
		if operation.Kind == "reliability.timeout" {
			codepolicyAttributes["duration_resolution"] = operation.DurationResolution
			if operation.DurationResolution == "exact" {
				codepolicyAttributes["duration_ns"] = operation.DurationNanos
			}
		}
		if strings.HasPrefix(operation.Kind, "lock.") {
			codepolicyAttributes["lock_mode"] = operation.LockMode
		}
		if strings.HasPrefix(operation.Kind, "database.") {
			codepolicyAttributes["table_name"] = operation.DatabaseTable
			codepolicyAttributes["table_resolution"] = operation.DatabaseTableResolution
			codepolicyAttributes["database_query_resolution"] = operation.DatabaseQueryResolution
			codepolicyAttributes["database_timeout_resolution"] = operation.DatabaseTimeoutResolution
			if operation.DatabaseTimeoutResolution == "exact" {
				codepolicyAttributes["database_timeout_ns"] = operation.DatabaseTimeoutNanos
			}
		}
		operationNode := addNodeWithKey("operation", operation.Kind, operation.Kind+":"+source, location, map[string]map[string]any{
			"codepolicy": codepolicyAttributes,
			"go":         {"resolution": operation.Resolution, "caller": operation.Caller, "call_kind": operation.CallKind},
		}, evidenceID)
		if operation.Kind == "database.write" {
			databaseWriteOperations = append(databaseWriteOperations, databaseWriteOperation{node: operationNode, ssaID: operation.SSAOperationID, receiverValueID: operation.SSAReceiverValueID, receiverType: operation.SSAReceiverType})
		}
		if operation.SSAOperationID != "" {
			semanticOperationNodesBySSAID[operation.SSAOperationID] = operationNode
			for _, block := range controlFlow.Blocks {
				if block.ID == operation.SSAOperationID || strings.HasPrefix(operation.SSAOperationID, block.ID+"#ctx:") {
					codepolicyAttributes["control_flow_block_id"] = block.ID
					result.Nodes[operationNode].Attributes["codepolicy"] = codepolicyAttributes
					break
				}
			}
			if strings.HasPrefix(operation.Kind, "database.") {
				databaseQueryOperationNodesBySSAID[operation.SSAOperationID] = operationNode
			}
			if operation.DatabaseQueryValueID != "" {
				databaseQueryValuesBySSAOperation[operation.SSAOperationID] = operation.DatabaseQueryValueID
			}
		}
		if isHandleOperationKind(operation.Kind) {
			handleOperationNodes = append(handleOperationNodes, handleOperationNode{kind: operation.Kind, ssaID: operation.SSAOperationID, node: operationNode, mode: operation.LockMode, callKind: operation.CallKind})
		}
		addEdge("contains", caller, operationNode, "extracted", "exact", "operation:"+operation.Kind+":"+source, []string{evidenceID}, nil)
		var related []string
		if target != "" {
			related = append(related, target)
			addEdge("references", operationNode, target, "extracted", "exact", "operation-target:"+operation.Kind+":"+source, []string{evidenceID}, nil)
		}
		certainty := "exact"
		if operation.Kind == "reliability.panic" {
			if operation.Resolution == "possible" {
				certainty = "possible"
			} else if operation.Resolution != "external" && operation.Resolution != "exact" {
				certainty = "unknown"
			}
		}
		addRelatedFact(operation.Kind, operationNode, "extracted", certainty, source, related, []string{evidenceID}, map[string]map[string]any{
			"codepolicy": codepolicyAttributes,
		})
		if operation.Kind == "network.request" {
			outboundRequests = append(outboundRequests, outboundRequest{
				node: operationNode, source: source, method: operation.RequestMethod, path: operation.RequestPath,
				resolution: operation.RequestResolution, evidenceID: evidenceID,
			})
		}
	}

	tlsConfigurations := goanalyzer.ExtractTLSVerificationConfigurations(analysis)
	for _, configuration := range tlsConfigurations {
		caller := symbolIDs[configuration.Function]
		if caller == "" && configuration.Function != "" {
			caller = addNode("function", configuration.Function, nil, map[string]map[string]any{"go": {"synthetic": true}})
			symbolIDs[configuration.Function] = caller
		}
		source := fmt.Sprintf("%s:%d:%d:tls.InsecureSkipVerify", configuration.File, configuration.Line, configuration.Column)
		evidenceID := addEvidence("source.security_configuration", "go.tls_config", configuration.File, configuration.Line, configuration.Column)
		location := &model.Location{Path: configuration.File, StartLine: configuration.Line, StartColumn: configuration.Column}
		attributes := map[string]any{
			"setting":    "tls_certificate_verification",
			"enabled":    configuration.Enabled,
			"resolution": configuration.Resolution,
		}
		certainty := configuration.Resolution
		if certainty != "exact" {
			certainty = "unknown"
		}
		configurationNode := addNodeWithKey("operation", "security.tls_certificate_verification", source, location, map[string]map[string]any{
			"codepolicy": attributes,
			"go":         {"caller": configuration.Function, "resolution": configuration.Resolution},
		}, evidenceID)
		if caller != "" {
			addEdge("contains", caller, configurationNode, "extracted", certainty, "tls-config:"+source, []string{evidenceID}, nil)
		}
		addFact("security.tls_certificate_verification", configurationNode, "extracted", certainty, source, []string{evidenceID}, map[string]map[string]any{"codepolicy": attributes})
	}
	credentialLiterals := goanalyzer.ExtractStringLiteralDeclarations(analysis)
	for _, literal := range credentialLiterals {
		symbol := symbolIDs[literal.Declaration]
		if symbol == "" {
			continue
		}
		source := fmt.Sprintf("%s:%d:%d:credential-literal", literal.File, literal.Line, literal.Column)
		evidenceID := addEvidence("source.credential_literal", "go.literal", literal.File, literal.Line, literal.Column)
		addFact("security.credential_literal", symbol, "extracted", "exact", source, []string{evidenceID}, map[string]map[string]any{
			"codepolicy": {"literal_kind": "string"},
		})
	}

	for _, construction := range goanalyzer.ExtractObjectConstructions(analysis) {
		caller := symbolIDs[construction.Caller]
		if caller == "" {
			caller = packageIDs[construction.CallerPackage]
		}
		if caller == "" {
			continue
		}
		source := fmt.Sprintf("%s:%d:%d:%s:%s", construction.File, construction.Line, construction.Column, construction.Operation, construction.TypePackage+"."+construction.TypeName)
		evidenceID := addEvidence("source.object_construction", "go.analyzer", construction.File, construction.Line, construction.Column)
		location := &model.Location{Path: construction.File, StartLine: construction.Line, StartColumn: construction.Column}
		attributes := map[string]any{
			"operation":         construction.Operation,
			"construction_kind": construction.Kind,
			"type_name":         construction.TypeName,
			"type_package":      construction.TypePackage,
			"creator":           construction.Creator,
			"factory_target":    construction.FactoryTarget,
			"resolution":        construction.Resolution,
		}
		operationNode := addNodeWithKey("operation", construction.Operation, source, location, map[string]map[string]any{
			"codepolicy": attributes,
			"go":         {"caller": construction.Caller, "resolution": construction.Resolution},
		}, evidenceID)
		addEdge("contains", caller, operationNode, "extracted", construction.Resolution, "construction:"+source, []string{evidenceID}, nil)
		if construction.TypeDeclarationID != "" {
			if typeNode := symbolIDs[construction.TypeDeclarationID]; typeNode != "" {
				addEdge("references", operationNode, typeNode, "extracted", construction.Resolution,
					"construction-type:"+source, []string{evidenceID}, nil)
			}
		}
	}

	type apiHandlerSchemas struct {
		requestSchema            map[string]any
		requestResolution        string
		requestEvidence          []string
		responseSchema           map[string]any
		responseResolution       string
		responseEvidence         []string
		responseFormat           string
		responseFormatResolution string
	}
	handlerSchemas := map[string]apiHandlerSchemas{}
	handlerErrorResponses := map[string][]map[string]any{}
	handlerErrorResolution := map[string]string{}
	for _, call := range calls.Calls {
		if call.Target == "net/http.Error" || call.Target == "net/http.NotFound" {
			statusResolution := call.ResponseResolution
			if statusResolution == "" || call.ResponseStatus < 400 {
				statusResolution = "unknown"
			}
			evidenceID := addEvidence("source.api_error_response", "go.net_http", call.File, call.Line, call.Column)
			handlerErrorResponses[call.Caller] = append(handlerErrorResponses[call.Caller], map[string]any{
				"status":                     call.ResponseStatus,
				"status_resolution":          statusResolution,
				"response_format":            "text/plain",
				"response_format_resolution": "exact",
				"evidence":                   []string{evidenceID},
			})
			if statusResolution != "exact" {
				handlerErrorResolution[call.Caller] = "unknown"
			} else if handlerErrorResolution[call.Caller] == "" {
				handlerErrorResolution[call.Caller] = "exact"
			}
		}
		if call.RequestSchemaResolution != "" {
			schema := handlerSchemas[call.Caller]
			if schema.requestResolution != "" {
				schema.requestSchema = nil
				schema.requestResolution = "unsupported"
			} else {
				schema.requestSchema = call.RequestSchema
				schema.requestResolution = call.RequestSchemaResolution
			}
			schema.requestEvidence = append(schema.requestEvidence, addEvidence("source.api_request_schema", "go.encoding_json", call.File, call.Line, call.Column))
			handlerSchemas[call.Caller] = schema
		}
		if call.ResponseSchemaResolution != "" {
			schema := handlerSchemas[call.Caller]
			if schema.responseResolution != "" {
				schema.responseSchema = nil
				schema.responseResolution = "unsupported"
			} else {
				schema.responseSchema = call.ResponseSchema
				schema.responseResolution = call.ResponseSchemaResolution
			}
			schema.responseEvidence = append(schema.responseEvidence, addEvidence("source.api_response_schema", "go.encoding_json", call.File, call.Line, call.Column))
			if schema.responseFormatResolution != "unsupported" {
				schema.responseFormat = "application/json"
				schema.responseFormatResolution = "exact"
			}
			handlerSchemas[call.Caller] = schema
		}
		if call.ResponseBodyResolution != "" && call.ResponseSchemaResolution == "" {
			schema := handlerSchemas[call.Caller]
			schema.responseFormat = ""
			schema.responseFormatResolution = "unsupported"
			schema.responseEvidence = append(schema.responseEvidence, addEvidence("source.api_response_format", "go.net_http", call.File, call.Line, call.Column))
			handlerSchemas[call.Caller] = schema
		}
	}
	apiRouteUnresolved := 0
	type apiRouteContract struct {
		node, method, path, resolution string
		evidenceID                     string
	}
	var apiRoutes []apiRouteContract
	for _, call := range calls.Calls {
		if call.RouteResolution == "" {
			continue
		}
		caller := symbolIDs[call.Caller]
		if caller == "" {
			apiRouteUnresolved++
			continue
		}
		source := fmt.Sprintf("%s:%d:%d:%s:%s", call.File, call.Line, call.Column, call.Target, call.RoutePath)
		evidenceID := addEvidence("source.api_route", "go.net_http", call.File, call.Line, call.Column)
		location := (*model.Location)(nil)
		if call.File != "" && call.Line > 0 {
			location = &model.Location{Path: call.File, StartLine: call.Line, StartColumn: call.Column}
		}
		attributes := map[string]any{
			"resolution":         call.RouteResolution,
			"handler_resolution": call.RouteHandlerResolution,
			"target":             call.Target,
		}
		if call.RouteMethod != "" {
			attributes["method"] = call.RouteMethod
		}
		if call.RoutePath != "" {
			attributes["path"] = call.RoutePath
		}
		if call.RouteHandler != "" {
			attributes["handler"] = call.RouteHandler
			if errors := handlerErrorResponses[call.RouteHandler]; len(errors) > 0 {
				attributes["error_responses"] = errors
				attributes["error_response_resolution"] = handlerErrorResolution[call.RouteHandler]
			} else {
				attributes["error_response_resolution"] = "unknown"
			}
			if schemas, ok := handlerSchemas[call.RouteHandler]; ok {
				if schemas.requestResolution != "" {
					attributes["request_schema_resolution"] = schemas.requestResolution
					if schemas.requestSchema != nil {
						attributes["request_schema"] = schemas.requestSchema
					}
					attributes["request_schema_evidence"] = unique(schemas.requestEvidence)
				}
				if schemas.responseResolution != "" {
					attributes["response_schema_resolution"] = schemas.responseResolution
					if schemas.responseSchema != nil {
						attributes["response_schema"] = schemas.responseSchema
					}
					attributes["response_schema_evidence"] = unique(schemas.responseEvidence)
				}
				if schemas.responseFormatResolution != "" {
					attributes["response_format_resolution"] = schemas.responseFormatResolution
					if schemas.responseFormat != "" {
						attributes["response_format"] = schemas.responseFormat
					}
					attributes["response_format_evidence"] = unique(schemas.responseEvidence)
				}
			}
		}
		routeNode := addNodeWithKey("operation", "api.route", source, location, map[string]map[string]any{
			"codepolicy": attributes,
			"go":         {"caller": call.Caller, "resolution": call.Resolution},
		}, evidenceID)
		addEdge("contains", caller, routeNode, "extracted", call.RouteResolution, "route:"+source, []string{evidenceID}, nil)
		related := []string{}
		if handlerNode := symbolIDs[call.RouteHandler]; handlerNode != "" {
			related = append(related, handlerNode)
			addEdge("references", routeNode, handlerNode, "extracted", call.RouteHandlerResolution, "route-handler:"+source, []string{evidenceID}, nil)
		}
		addRelatedFact("api.route", routeNode, "extracted", call.RouteResolution, source, related, []string{evidenceID}, map[string]map[string]any{
			"codepolicy": attributes,
		})
		apiRoutes = append(apiRoutes, apiRouteContract{node: routeNode, method: call.RouteMethod, path: call.RoutePath, resolution: call.RouteResolution, evidenceID: evidenceID})
		if call.RouteResolution != "exact" || call.RouteHandlerResolution != "exact" {
			apiRouteUnresolved++
		}
	}
	componentCommunicationUnresolved := 0
	for _, request := range outboundRequests {
		matches := make([]apiRouteContract, 0, 1)
		if request.resolution == "exact" {
			for _, route := range apiRoutes {
				if route.resolution == "exact" && route.path == request.path && (route.method == request.method || route.method == "ANY") {
					matches = append(matches, route)
				}
			}
		}
		resolution, reason := "unknown", "request_destination_or_api_contract_unresolved"
		var related []string
		if request.resolution == "exact" && len(matches) == 1 {
			// Method and path identify a contract candidate, but this version has
			// no declared server host-to-component mapping to prove the destination.
			resolution, reason = "possible", "destination_service_unmapped"
			related = append(related, matches[0].node)
			addEdge("references", request.node, matches[0].node, "derived", resolution,
				"http-contract-candidate:"+request.source, []string{request.evidenceID, matches[0].evidenceID},
				map[string]map[string]any{"codepolicy": {"method": request.method, "path": request.path}})
		} else if len(matches) > 1 {
			reason = "ambiguous_api_contract"
		} else if request.resolution == "exact" {
			reason = "no_matching_api_contract"
		}
		attributes := map[string]any{"resolution": resolution, "reason": reason}
		if request.method != "" {
			attributes["method"] = request.method
		}
		if request.path != "" {
			attributes["path"] = request.path
		}
		addRelatedFact("component.communication", request.node, "derived", resolution, request.source,
			related, []string{request.evidenceID}, map[string]map[string]any{"codepolicy": attributes})
		componentCommunicationUnresolved++
	}
	apiResponseUnresolved := 0
	for _, call := range calls.Calls {
		if call.ResponseResolution == "" && call.ResponseBodyResolution == "" {
			continue
		}
		caller := symbolIDs[call.Caller]
		if caller == "" {
			apiResponseUnresolved++
			continue
		}
		source := fmt.Sprintf("%s:%d:%d:%s", call.File, call.Line, call.Column, call.Target)
		evidenceID := addEvidence("source.api_response", "go.net_http", call.File, call.Line, call.Column)
		location := (*model.Location)(nil)
		if call.File != "" && call.Line > 0 {
			location = &model.Location{Path: call.File, StartLine: call.Line, StartColumn: call.Column}
		}
		certainty := call.ResponseResolution
		if certainty == "" {
			certainty = call.ResponseBodyResolution
		}
		attributes := map[string]any{
			"resolution": certainty,
			"target":     call.Target,
			"body_write": call.ResponseBodyResolution != "",
		}
		if call.SSAOperationID != "" {
			attributes["ssa_operation_id"] = call.SSAOperationID
		}
		if certainty == "exact" {
			attributes["status"] = call.ResponseStatus
		}
		responseNode := addNodeWithKey("operation", "api.response", source, location, map[string]map[string]any{
			"codepolicy": attributes,
			"go":         {"caller": call.Caller},
		}, evidenceID)
		addEdge("contains", caller, responseNode, "extracted", certainty, "response:"+source, []string{evidenceID}, nil)
		addFact("api.response", responseNode, "extracted", certainty, source, []string{evidenceID}, map[string]map[string]any{
			"codepolicy": attributes,
		})
		if certainty != "exact" {
			apiResponseUnresolved++
		}
	}

	controlFlowFunctions := map[string]string{}
	for _, function := range controlFlow.Functions {
		functionNode := symbolIDs[function.ID]
		if functionNode == "" {
			location := &model.Location{Path: function.File, StartLine: function.Line}
			functionNode = addNodeWithKey("function", function.Name, function.ID, location,
				map[string]map[string]any{"go": {"synthetic": true, "function_id": function.ID}})
			symbolIDs[function.ID] = functionNode
		}
		controlFlowFunctions[function.ID] = functionNode
	}
	controlFlowBlocks := map[string]string{}
	for _, block := range controlFlow.Blocks {
		var location *model.Location
		var evidenceIDs []string
		if block.File != "" && block.Line > 0 {
			location = &model.Location{Path: block.File, StartLine: block.Line}
			evidenceIDs = append(evidenceIDs, addEvidence("source.control_flow", "go.cfg", block.File, block.Line, 0))
		}
		node := addNodeWithKey("language_specific.go_basic_block", block.ID, block.ID, location, map[string]map[string]any{
			"go": {"function_id": block.Function, "index": block.Index, "kind": block.Kind, "return": block.Return, "actions": block.Actions},
		}, evidenceIDs...)
		if block.CallContext != "" {
			modelNode := result.Nodes[node]
			modelNode.Attributes["go"]["call_context"] = block.CallContext
			result.Nodes[node] = modelNode
		}
		controlFlowBlocks[block.ID] = node
		if functionNode := controlFlowFunctions[block.Function]; functionNode != "" {
			addEdge("contains", functionNode, node, "extracted", "exact", "cfg:"+block.ID, nil, nil)
		}
	}
	for _, function := range controlFlow.Functions {
		functionNode := controlFlowFunctions[function.ID]
		if functionNode == "" {
			continue
		}
		node := result.Nodes[functionNode]
		if node.Attributes == nil {
			node.Attributes = map[string]map[string]any{}
		}
		if node.Attributes["go"] == nil {
			node.Attributes["go"] = map[string]any{}
		}
		node.Attributes["go"]["cfg_entry_block"] = function.EntryBlock
		node.Attributes["go"]["ssa_entry_block"] = function.SSAEntryBlock
		node.Attributes["go"]["ssa_exit_blocks"] = function.SSAExitBlocks
		result.Nodes[functionNode] = node
		if entry := controlFlowBlocks[function.SSAEntryBlock]; entry != "" {
			addEdge("control_flow_entry", functionNode, entry, "extracted", "exact", "ssa:"+function.ID, nil, nil)
		}
		for _, exitBlock := range function.SSAExitBlocks {
			if exit := controlFlowBlocks[exitBlock]; exit != "" {
				addEdge("control_flow_exit", functionNode, exit, "extracted", "exact", "ssa:"+function.ID+":"+exitBlock, nil, nil)
			}
		}
	}
	for _, edge := range controlFlow.Edges {
		from, to := controlFlowBlocks[edge.From], controlFlowBlocks[edge.To]
		if from == "" || to == "" {
			continue
		}
		attributes := map[string]map[string]any{"go": {"control_flow_kind": edge.Kind}}
		if edge.Condition != "" {
			attributes["go"]["control_flow_condition"] = edge.Condition
		}
		edgeKind := "flows_to"
		if edge.Kind == "dominates" {
			edgeKind = "control_flow_dominates"
		}
		addEdge(edgeKind, from, to, "extracted", "exact", edge.Kind, nil, attributes)
	}
	dataFlowValueIDs := make(map[string]string, len(dataFlow.Values))
	for _, value := range dataFlow.Values {
		var location *model.Location
		var evidenceIDs []string
		if value.File != "" && value.Line > 0 {
			location = &model.Location{Path: value.File, StartLine: value.Line}
			evidenceIDs = append(evidenceIDs, addEvidence("source.data_flow", "go.ssa", value.File, value.Line, 0))
		}
		dataFlowValueIDs[value.ID] = addNodeWithKey("language_specific.go_value", value.Kind, value.ID, location,
			map[string]map[string]any{"go": {"function_id": value.Function, "value_kind": value.Kind, "type": value.Type, "field_owner_package": value.FieldOwnerPackage, "field_owner_type": value.FieldOwnerType}}, evidenceIDs...)
	}
	controlFlowByID := make(map[string]goanalyzer.ControlFlowBlock, len(controlFlow.Blocks))
	for _, block := range controlFlow.Blocks {
		controlFlowByID[block.ID] = block
	}
	for _, edge := range dataFlow.Edges {
		from, to := dataFlowValueIDs[edge.From], dataFlowValueIDs[edge.To]
		if from == "" {
			from = controlFlowBlocks[edge.From]
		}
		if to == "" {
			to = controlFlowBlocks[edge.To]
		}
		if to == "" {
			to = semanticOperationNodesBySSAID[edge.To]
		}
		if from == "" || to == "" {
			continue
		}
		var evidenceIDs []string
		if block := controlFlowByID[edge.From]; block.File != "" && block.Line > 0 {
			evidenceIDs = append(evidenceIDs, addEvidence("source.data_flow", "go.ssa", block.File, block.Line, 0))
		}
		if block := controlFlowByID[edge.To]; block.File != "" && block.Line > 0 {
			evidenceIDs = append(evidenceIDs, addEvidence("source.data_flow", "go.ssa", block.File, block.Line, 0))
		}
		goAttributes := map[string]any{"data_flow_kind": edge.Kind}
		if databaseQueryValuesBySSAOperation[edge.To] == edge.From && semanticOperationNodesBySSAID[edge.To] == to {
			goAttributes["sql_query_input"] = true
		}
		if edge.OperationID != "" {
			goAttributes["ssa_operation_id"] = edge.OperationID
		}
		addEdge("flows_to", from, to, "extracted", "exact", edge.Kind, evidenceIDs,
			map[string]map[string]any{"go": goAttributes})
		if databaseQueryValuesBySSAOperation[edge.To] == edge.From {
			if operationNode := databaseQueryOperationNodesBySSAID[edge.To]; operationNode != "" {
				source := "sql-query-input:" + edge.From + ":" + edge.To
				if _, exists := databaseQueryInputEdges[source]; !exists {
					databaseQueryInputEdges[source] = struct{}{}
					addEdge("flows_to", from, operationNode, "extracted", "exact", source, evidenceIDs,
						map[string]map[string]any{"go": {"data_flow_kind": edge.Kind, "sql_query_input": true}})
				}
			}
		}
		if edge.Kind == "value.use" {
			if inputValue := dataFlowValueIDs[edge.From]; inputValue != "" {
				if operationNode := semanticOperationNodesBySSAID[edge.To]; operationNode != "" {
					addEdge("flows_to", inputValue, operationNode, "extracted", "exact", "semantic-input:"+edge.From+":"+edge.To, evidenceIDs,
						map[string]map[string]any{"go": {"data_flow_kind": "direct_call_argument"}})
				}
			}
		}
	}
	resourceValues := make(map[string]goanalyzer.DataFlowValue, len(dataFlow.Values))
	for _, value := range dataFlow.Values {
		resourceValues[value.ID] = value
	}
	acquiredValues := make(map[string][]string)
	releasedValues := make(map[string][]string)
	for _, operation := range handleOperationNodes {
		if operation.ssaID == "" {
			continue
		}
		for _, edge := range dataFlow.Edges {
			if operation.kind == "lock.acquire" && edge.To == operation.ssaID && edge.Kind == "value.use" && isResourceValue(resourceValues[edge.From]) {
				acquiredValues[operation.node] = append(acquiredValues[operation.node], edge.From)
			}
			if isHandleAcquisitionKind(operation.kind) && edge.From == operation.ssaID && edge.Kind == "value.definition" {
				value := resourceValues[edge.To]
				if isTupleValueType(value.Type) {
					for _, extracted := range dataFlow.Edges {
						if extracted.From == edge.To && extracted.Kind == "value.transform" && isResourceValue(resourceValues[extracted.To]) {
							acquiredValues[operation.node] = append(acquiredValues[operation.node], extracted.To)
						}
					}
				} else if isResourceValue(value) {
					acquiredValues[operation.node] = append(acquiredValues[operation.node], edge.To)
				}
			}
			if isHandleTerminalKind(operation.kind) && edge.To == operation.ssaID && edge.Kind == "value.use" && isResourceValue(resourceValues[edge.From]) {
				releasedValues[operation.node] = append(releasedValues[operation.node], edge.From)
			}
		}
	}
	resourceAliases := make(map[string][]string)
	for _, edge := range dataFlow.Edges {
		switch edge.Kind {
		case "value.transform", "value.merge", "field.store", "field.load", "field.alias", "memory.store", "memory.load", "memory.alias", "argument", "return":
			if !isResourceValue(resourceValues[edge.From]) || !isResourceValue(resourceValues[edge.To]) {
				continue
			}
			resourceAliases[edge.From] = append(resourceAliases[edge.From], edge.To)
			resourceAliases[edge.To] = append(resourceAliases[edge.To], edge.From)
		}
	}
	reachable := func(starts []string) map[string]bool {
		seen := make(map[string]bool)
		queue := append([]string(nil), starts...)
		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]
			if seen[current] {
				continue
			}
			seen[current] = true
			queue = append(queue, resourceAliases[current]...)
		}
		return seen
	}
	for _, write := range databaseWriteOperations {
		matches := make([]string, 0, 1)
		if write.receiverValueID != "" {
			for _, acquisition := range handleOperationNodes {
				if acquisition.kind != "transaction.begin" || len(acquiredValues[acquisition.node]) == 0 {
					continue
				}
				if reachable(acquiredValues[acquisition.node])[write.receiverValueID] {
					matches = append(matches, acquisition.node)
				}
			}
		}
		for index := range result.Facts {
			fact := &result.Facts[index]
			if fact.Subject != write.node || fact.Kind != "database.write" {
				continue
			}
			if len(matches) == 1 {
				fact.Related = unique(append(fact.Related, matches[0]))
				setCodepolicyAttribute(fact, "transaction_handle_resolution", "exact")
			} else if len(matches) > 1 {
				setCodepolicyAttribute(fact, "transaction_handle_resolution", "ambiguous")
			} else {
				setCodepolicyAttribute(fact, "transaction_handle_resolution", "unresolved")
			}
			if write.receiverType != "" {
				setCodepolicyAttribute(fact, "ssa_receiver_type", write.receiverType)
			}
		}
	}
	provenResourceHandles := make(map[string]bool)
	resourceReleaseSitesByAcquisition := make(map[string][]handleOperationNode)
	provenTransactionOperations := make(map[string]bool)
	transactionOutcomesByAcquisition := make(map[string][]handleOperationNode)
	for _, release := range handleOperationNodes {
		if !isHandleTerminalKind(release.kind) || len(releasedValues[release.node]) == 0 {
			continue
		}
		matches := make([]string, 0, 1)
		for _, acquire := range handleOperationNodes {
			if !canLinkHandleOperations(acquire, release) || len(acquiredValues[acquire.node]) == 0 {
				continue
			}
			aliases := reachable(acquiredValues[acquire.node])
			linked := false
			for _, valueID := range releasedValues[release.node] {
				if aliases[valueID] {
					linked = true
					break
				}
			}
			if linked {
				matches = append(matches, acquire.node)
			}
		}
		if len(matches) != 1 {
			continue
		}
		acquisition := findHandleOperation(handleOperationNodes, matches[0])
		if acquisition != nil && acquisition.kind == "transaction.begin" && strings.HasPrefix(release.kind, "transaction.") {
			transactionOutcomesByAcquisition[acquisition.node] = append(transactionOutcomesByAcquisition[acquisition.node], release)
		}
		if acquisition != nil && (release.kind == "resource.release" || release.kind == "lock.release") {
			resourceReleaseSitesByAcquisition[acquisition.node] = append(resourceReleaseSitesByAcquisition[acquisition.node], release)
		}
		releaseProven := acquisition != nil && (release.kind == "resource.release" || release.kind == "lock.release") &&
			handleReleasePairOnAllPaths(*acquisition, release, controlFlow, calls.Calls, dataFlow)
		for index := range result.Facts {
			fact := &result.Facts[index]
			if fact.Subject == release.node && fact.Kind == release.kind {
				fact.Related = unique(append(fact.Related, matches[0]))
				if releaseProven {
					setCodepolicyAttribute(fact, "release_guarantee", "all_exit_paths")
				}
			}
			if fact.Subject == matches[0] && (fact.Kind == "resource.acquire" || fact.Kind == "transaction.begin" || fact.Kind == "lock.acquire") {
				fact.Related = unique(append(fact.Related, release.node))
				if releaseProven {
					setCodepolicyAttribute(fact, "release_guarantee", "all_exit_paths")
				}
			}
		}
		if releaseProven {
			provenResourceHandles[release.node] = true
			provenResourceHandles[matches[0]] = true
		}
	}
	for acquisitionNode, releases := range resourceReleaseSitesByAcquisition {
		acquisition := findHandleOperation(handleOperationNodes, acquisitionNode)
		if acquisition == nil || !handleReleaseSitesProven(*acquisition, releases, controlFlow, calls.Calls, dataFlow) {
			continue
		}
		provenResourceHandles[acquisitionNode] = true
		for index := range result.Facts {
			fact := &result.Facts[index]
			if fact.Subject == acquisitionNode && (fact.Kind == "resource.acquire" || fact.Kind == "lock.acquire") {
				setCodepolicyAttribute(fact, "release_guarantee", "all_exit_paths")
			}
		}
		for _, release := range releases {
			provenResourceHandles[release.node] = true
			for index := range result.Facts {
				fact := &result.Facts[index]
				if fact.Subject != release.node || fact.Kind != release.kind {
					continue
				}
				if len(releases) == 1 {
					setCodepolicyAttribute(fact, "release_guarantee", "all_exit_paths")
				} else {
					setCodepolicyAttribute(fact, "release_set_guarantee", "all_exit_paths")
				}
			}
		}
	}
	for acquisitionNode, outcomes := range transactionOutcomesByAcquisition {
		acquisition := findHandleOperation(handleOperationNodes, acquisitionNode)
		if acquisition == nil || !transactionOutcomeAttemptedOnAllSuccessPaths(*acquisition, outcomes, controlFlow, dataFlow, calls.Calls) {
			continue
		}
		for index := range result.Facts {
			fact := &result.Facts[index]
			if fact.Subject != acquisitionNode && !contains(fact.Related, acquisitionNode) {
				continue
			}
			if fact.Kind == "transaction.begin" || fact.Kind == "transaction.commit" || fact.Kind == "transaction.rollback" {
				setCodepolicyAttribute(fact, "outcome_attempt_guarantee", "all_success_paths")
			}
		}
		provenTransactionOperations[acquisitionNode] = true
		for _, outcome := range outcomes {
			provenTransactionOperations[outcome.node] = true
		}
	}
	for _, acquisition := range handleOperationNodes {
		if acquisition.kind != "transaction.begin" {
			continue
		}
		resolution := transactionOutcomeResolution(acquisition, transactionOutcomesByAcquisition[acquisition.node], controlFlow, calls.Coverage, calls.Calls)
		for index := range result.Facts {
			fact := &result.Facts[index]
			if fact.Subject == acquisition.node && fact.Kind == "transaction.begin" {
				setCodepolicyAttribute(fact, "outcome_attempt_resolution", resolution)
			}
		}
	}
	for _, write := range databaseWriteOperations {
		var transactionNode string
		for _, fact := range result.Facts {
			if fact.Subject == write.node && fact.Kind == "database.write" && fact.Attributes["codepolicy"]["transaction_handle_resolution"] == "exact" {
				for _, related := range fact.Related {
					if begin := findHandleOperation(handleOperationNodes, related); begin != nil && begin.kind == "transaction.begin" {
						transactionNode = related
						break
					}
				}
			}
		}
		if transactionNode == "" {
			continue
		}
		var rollbacks []handleOperationNode
		for _, outcome := range transactionOutcomesByAcquisition[transactionNode] {
			if outcome.kind == "transaction.rollback" {
				rollbacks = append(rollbacks, outcome)
			}
		}
		writeOperation := handleOperationNode{kind: "database.write", ssaID: write.ssaID, node: write.node}
		resolution, guaranteed := transactionWriteRollbackGuarantee(writeOperation, rollbacks, controlFlow, dataFlow, calls.Calls)
		for index := range result.Facts {
			fact := &result.Facts[index]
			if fact.Subject != write.node || fact.Kind != "database.write" {
				continue
			}
			setCodepolicyAttribute(fact, "rollback_on_error_resolution", resolution)
			if guaranteed {
				setCodepolicyAttribute(fact, "rollback_on_error_guarantee", "all_error_paths")
			}
		}
	}

	addCoverage := func(feature, status, reasonCode, reason string, unresolved int) {
		item := model.Coverage{Feature: feature, Scope: "repository", Status: status, UnresolvedCount: unresolved}
		if status != "complete" {
			item.ReasonCode, item.Reason = reasonCode, reason
		}
		result.Coverage = append(result.Coverage, item)
	}
	securityConfigurationStatus := "complete"
	if analysis.Coverage.Syntax != "complete" || analysis.Coverage.Types != "complete" {
		securityConfigurationStatus = "partial"
	}
	securityConfigurationUnresolved := 0
	if securityConfigurationStatus != "complete" {
		securityConfigurationUnresolved = 1
	}
	addCoverage("security_configuration", securityConfigurationStatus, "security_configuration_incomplete", "TLS verification configuration extraction requires complete Go syntax and type analysis", securityConfigurationUnresolved)
	credentialLiteralStatus := "complete"
	if analysis.Coverage.Syntax != "complete" || analysis.Coverage.Types != "complete" {
		credentialLiteralStatus = "partial"
	}
	credentialLiteralUnresolved := 0
	if credentialLiteralStatus != "complete" {
		credentialLiteralUnresolved = 1
	}
	addCoverage("credential_literals", credentialLiteralStatus, "credential_literal_extraction_incomplete", "credential literal extraction requires complete Go syntax and type analysis", credentialLiteralUnresolved)
	loaderStatus := repository.Coverage.Status
	if loaderStatus != "complete" && loaderStatus != "partial" && loaderStatus != "error" {
		loaderStatus = "partial"
	}
	addCoverage("source_files", loaderStatus, "loader_incomplete", reasonOr(repository.Coverage.Reason, "repository file discovery was incomplete"), repository.Coverage.UnresolvedCount)
	addCoverage("syntax", coverageStatus(analysis.Coverage.Syntax), "syntax_incomplete", "one or more Go files could not be parsed", countDiagnostics(analysis.Diagnostics, "syntax_error"))
	addCoverage("types", coverageStatus(analysis.Coverage.Types), "types_incomplete", "one or more Go packages could not be type checked", countDiagnostics(analysis.Diagnostics, "type_error"))
	addCoverage("symbols", coverageStatus(analysis.Coverage.Types), "symbols_incomplete", "symbol extraction depends on complete Go type information", countDiagnostics(analysis.Diagnostics, "type_error"))
	dependencyStatus := coverageStatus(analysis.DependencyCoverage)
	addCoverage("dependencies", dependencyStatus, "dependencies_incomplete", "one or more Go imports could not be resolved", countUnresolved(analysis.Dependencies))
	callStatus := coverageStatus(calls.Coverage)
	addCoverage("call_graph", callStatus, "call_graph_incomplete", "one or more Go call targets could not be resolved", countUnknownCalls(calls.Calls))
	addCoverage("control_flow", coverageStatus(controlFlow.Coverage), "control_flow_incomplete", "one or more Go functions could not be represented completely", countDiagnosticsWithPrefix(controlFlow.Diagnostics, "control_flow"))
	addCoverage("data_flow", coverageStatus(dataFlow.Coverage), "data_flow_incomplete", "Go SSA data-flow coverage is partial", countDiagnosticsWithPrefix(dataFlow.Diagnostics, "data_flow"))
	externalCallSites := map[string]bool{}
	for _, call := range calls.Calls {
		if call.Resolution == "external" {
			externalCallSites[semanticCallSiteKey(call.File, call.Line, call.Column, call.Caller, call.Target)] = true
		}
	}
	classifiedExternalSites := map[string]bool{}
	unresolvedExternalSites := map[string]bool{}
	for _, operation := range semanticOperations {
		key := semanticCallSiteKey(operation.File, operation.Line, operation.Column, operation.Caller, operation.Target)
		classifiedExternalSites[key] = true
		if (strings.HasPrefix(operation.Kind, "network.") && operation.DestinationResolution != "exact") ||
			(operation.Kind == "reliability.timeout" && operation.DurationResolution != "exact") {
			unresolvedExternalSites[key] = true
		}
	}
	unclassifiedExternalCalls := len(externalCallSites)
	for key := range classifiedExternalSites {
		if externalCallSites[key] {
			unclassifiedExternalCalls--
		}
	}
	for key := range unresolvedExternalSites {
		if externalCallSites[key] {
			unclassifiedExternalCalls++
		}
	}
	semanticOperationStatus := "complete"
	if unclassifiedExternalCalls > 0 {
		semanticOperationStatus = "partial"
	}
	addCoverage("semantic_operations", semanticOperationStatus, "semantic_operations_partial", "only supported resolved Go library symbols are classified; other operations remain unknown", unclassifiedExternalCalls)
	for _, feature := range []string{"classifications", "security_flows", "privacy_flows", "observability", "domain_constraints"} {
		addCoverage(feature, "unsupported", "not_implemented", "this Go analysis feature is not implemented yet", 0)
	}
	addCoverage("component_communication", "partial", "component_communication_partial", "net/http request method and path can be compared with extracted routes, but hostname-to-component mapping, RPC frameworks, and indirect transport configuration remain unresolved", componentCommunicationUnresolved)
	addCoverage("api_contracts", "partial", "api_contracts_partial", "net/http request method/path, Handle and HandleFunc routes, and selected response status calls are extracted; host mapping, other frameworks, and unresolved contracts remain unknown", apiRouteUnresolved+apiResponseUnresolved)
	addCoverage("reliability", "partial", "reliability_partial", "constant context.WithTimeout durations, supported retry boundaries and circuit breaker callbacks are extracted; dynamic timeout propagation, custom retry loops, and runtime behavior remain unresolved", countUnknownDurations(semanticOperations))
	addCoverage("transaction_state", "partial", "transaction_state_partial", "transaction identity and successful-path outcome attempts are proven only for supported same-function flows; cross-function outcomes, ambiguous error values, and unfinished paths remain unresolved", countUnprovenTransactionOperations(handleOperationNodes, provenTransactionOperations))
	addCoverage("resource_state", "partial", "resource_state_partial", "selected resource and lock handles are paired; unsupported APIs, process exits, and paths without a proven release remain unresolved", countUnprovenResourceOperations(handleOperationNodes, provenResourceHandles))

	diagnosticIDs := map[string]bool{}
	addDiagnostics := func(code, message, file string) {
		id, _ := model.StableID("diagnostic", code, message, file)
		if diagnosticIDs[id] {
			return
		}
		diagnosticIDs[id] = true
		severity := "warning"
		if strings.Contains(code, "error") {
			severity = "error"
		}
		diagnostic := model.Diagnostic{ID: id, Severity: severity, Code: safeReason(code), Message: message}
		if file != "" {
			evidenceID := addEvidence("source.diagnostic", "go.analyzer", file, 1, 0)
			diagnostic.EvidenceIDs = []string{evidenceID}
		}
		result.Diagnostics = append(result.Diagnostics, diagnostic)
	}
	for _, diagnostic := range repository.Diagnostics {
		addDiagnostics(diagnostic.Code, diagnostic.Message, diagnostic.Path)
	}
	for _, diagnostic := range analysis.Diagnostics {
		addDiagnostics(diagnostic.Code, diagnostic.Message, diagnostic.Path)
	}
	for _, diagnostic := range calls.Diagnostics {
		addDiagnostics(diagnostic.Code, diagnostic.Message, diagnostic.Path)
	}
	for _, diagnostic := range controlFlow.Diagnostics {
		addDiagnostics(diagnostic.Code, diagnostic.Message, diagnostic.Path)
	}
	for _, diagnostic := range dataFlow.Diagnostics {
		addDiagnostics(diagnostic.Code, diagnostic.Message, diagnostic.Path)
	}

	result.Normalize()
	if err := result.Validate(); err != nil {
		return model.Model{}, fmt.Errorf("validate Go system model: %w", err)
	}
	return result, nil
}

func nodeID(kind, name string) string {
	digest := sha256.Sum256([]byte("go\x00" + kind + "\x00" + name))
	return fmt.Sprintf("node:go:%s:sha256:%x", kind, digest)
}

func declarationKind(kind string) string {
	switch kind {
	case "function", "method", "type", "interface", "field":
		return kind
	default:
		return "language_specific.go_" + kind
	}
}

func coverageStatus(value string) string {
	if value == "complete" {
		return "complete"
	}
	if value == "error" {
		return "error"
	}
	return "partial"
}

func reasonOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func safeReason(value string) string {
	if value == "" {
		return "analysis_error"
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_' {
			return "analysis_error"
		}
	}
	return value
}

func countDiagnostics(diagnostics []goanalyzer.Diagnostic, code string) int {
	count := 0
	for _, diagnostic := range diagnostics {
		if diagnostic.Code == code {
			count++
		}
	}
	return count
}

func countDiagnosticsWithPrefix(diagnostics []goanalyzer.Diagnostic, prefix string) int {
	count := 0
	for _, diagnostic := range diagnostics {
		if strings.HasPrefix(diagnostic.Code, prefix) {
			count++
		}
	}
	return count
}

func countUnresolved(dependencies []goanalyzer.Dependency) int {
	count := 0
	for _, dependency := range dependencies {
		if dependency.Resolution == "unresolved" {
			count++
		}
	}
	return count
}

func countUnknownCalls(calls []goanalyzer.Call) int {
	count := 0
	for _, call := range calls {
		if call.Resolution == "unknown" {
			count++
		}
	}
	return count
}

func countUnknownDurations(operations []gosemantic.Operation) int {
	count := 0
	for _, operation := range operations {
		if operation.Kind == "reliability.timeout" && operation.DurationResolution != "exact" {
			count++
		}
	}
	return count
}

func countUnprovenTransactionOperations(operations []handleOperationNode, proven map[string]bool) int {
	count := 0
	for _, operation := range operations {
		if strings.HasPrefix(operation.kind, "transaction.") && !proven[operation.node] {
			count++
		}
	}
	return count
}

func countResourceOperations(operations []gosemantic.Operation) int {
	count := 0
	for _, operation := range operations {
		if operation.Kind == "resource.release" || operation.Kind == "resource.acquire" || operation.Kind == "lock.acquire" || operation.Kind == "lock.release" {
			count++
		}
	}
	return count
}

func isResourceValue(value goanalyzer.DataFlowValue) bool {
	if value.ID == "" || value.Type == "" || isTupleValueType(value.Type) || strings.Contains(value.Type, "error") {
		return false
	}
	return strings.HasPrefix(value.Type, "*") || strings.Contains(value.Type, ".") || strings.Contains(value.Type, "interface{")
}

func isHandleOperationKind(kind string) bool {
	return isHandleAcquisitionKind(kind) || isHandleTerminalKind(kind)
}

func isHandleAcquisitionKind(kind string) bool {
	return kind == "resource.acquire" || kind == "transaction.begin" || kind == "lock.acquire"
}

func isHandleTerminalKind(kind string) bool {
	return kind == "resource.release" || kind == "transaction.commit" || kind == "transaction.rollback" || kind == "lock.release"
}

func canLinkHandleOperations(acquisition, terminal handleOperationNode) bool {
	return acquisition.kind == "resource.acquire" && terminal.kind == "resource.release" ||
		acquisition.kind == "transaction.begin" && (terminal.kind == "transaction.commit" || terminal.kind == "transaction.rollback") ||
		acquisition.kind == "lock.acquire" && terminal.kind == "lock.release" && acquisition.mode != "" && acquisition.mode == terminal.mode
}

func findHandleOperation(operations []handleOperationNode, node string) *handleOperationNode {
	for index := range operations {
		if operations[index].node == node {
			return &operations[index]
		}
	}
	return nil
}

func setCodepolicyAttribute(fact *model.Fact, key, value string) {
	if fact.Attributes == nil {
		fact.Attributes = map[string]map[string]any{}
	}
	if fact.Attributes["codepolicy"] == nil {
		fact.Attributes["codepolicy"] = map[string]any{}
	}
	fact.Attributes["codepolicy"][key] = value
}

// handleReleaseOnAllReturns proves that a selected release call or defer
// registration is reached after acquisition on every modeled exit path in
// the same function. Cycles and process exits are treated conservatively.
func handleReleaseOnAllReturns(acquisition, release handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call, dataFlow goanalyzer.DataFlowGraph) bool {
	return handleReleaseSitesOnAllReturns(acquisition, []handleOperationNode{release}, controlFlow, calls, dataFlow)
}

func handleReleasePairOnAllPaths(acquisition, release handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call, dataFlow goanalyzer.DataFlowGraph) bool {
	if strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0] == strings.SplitN(release.ssaID, "#ssa:", 2)[0] {
		return handleReleaseOnAllReturns(acquisition, release, controlFlow, calls, dataFlow)
	}
	return handleInterproceduralReleasePair(acquisition, release, controlFlow, calls, dataFlow)
}

func handleReleaseSitesProven(acquisition handleOperationNode, releases []handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call, dataFlow goanalyzer.DataFlowGraph) bool {
	if len(releases) == 0 {
		return false
	}
	if strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0] == strings.SplitN(releases[0].ssaID, "#ssa:", 2)[0] {
		return handleReleaseSitesOnAllReturns(acquisition, releases, controlFlow, calls, dataFlow)
	}
	if len(releases) != 1 {
		return false
	}
	return handleInterproceduralReleasePair(acquisition, releases[0], controlFlow, calls, dataFlow)
}

func handleInterproceduralReleasePair(acquisition, release handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call, dataFlow goanalyzer.DataFlowGraph) bool {
	if acquisition.ssaID == "" || release.ssaID == "" {
		return false
	}
	acquireFunction := strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0]
	releaseFunction := strings.SplitN(release.ssaID, "#ssa:", 2)[0]
	if acquireFunction == "" || releaseFunction == "" || acquireFunction == releaseFunction {
		return false
	}
	acquireSitesByID := map[string]goanalyzer.Call{}
	releaseSitesByID := map[string]goanalyzer.Call{}
	for _, call := range calls {
		if call.Kind != "direct" || call.Resolution != "exact" || call.SSAOperationID == "" {
			continue
		}
		if call.Target == acquireFunction {
			acquireSitesByID[call.SSAOperationID] = call
		}
		if call.Target == releaseFunction {
			releaseSitesByID[call.SSAOperationID] = call
		}
	}
	acquireSites := make([]goanalyzer.Call, 0, len(acquireSitesByID))
	for _, call := range acquireSitesByID {
		acquireSites = append(acquireSites, call)
	}
	releaseSites := make([]goanalyzer.Call, 0, len(releaseSitesByID))
	for _, call := range releaseSitesByID {
		releaseSites = append(releaseSites, call)
	}
	if len(acquireSites) != 1 || len(releaseSites) != 1 || acquireSites[0].Caller != releaseSites[0].Caller {
		return false
	}
	if !allFunctionPathsReachOperation(acquireFunction, acquisition.ssaID, controlFlow, calls) ||
		!allFunctionPathsReachOperation(releaseFunction, release.ssaID, controlFlow, calls) {
		return false
	}
	callerAcquisition := handleOperationNode{ssaID: acquireSites[0].SSAOperationID}
	callerRelease := handleOperationNode{ssaID: releaseSites[0].SSAOperationID, callKind: releaseSites[0].Kind}
	return callerAcquisition.ssaID != "" && callerRelease.ssaID != "" &&
		handleReleaseAcrossExpandedCalls(callerAcquisition, callerRelease, controlFlow, calls)
}

// handleReleaseAcrossExpandedCalls proves that every interprocedural CFG path
// from the acquisition helper call reaches the release helper call. The
// context-sensitive CFG replaces ordinary sequence edges at statically
// resolved in-repository calls with call.target/call.return edges.
func handleReleaseAcrossExpandedCalls(acquisition, release handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call) bool {
	if acquisition.ssaID == "" || release.ssaID == "" {
		return false
	}
	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, block := range controlFlow.Blocks {
		if strings.Contains(block.ID, "#ssa:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[acquisition.ssaID]; !ok {
		return false
	}
	if _, ok := blocks[release.ssaID]; !ok {
		return false
	}
	adjacency := map[string][]string{}
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK {
			continue
		}
		switch edge.Kind {
		case "sequence", "successor", "branch.true", "branch.false", "call.target", "call.return", "defer.target", "defer.return":
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	nonReturning := map[string]bool{}
	for _, call := range calls {
		if call.SSAOperationID == "" || !isNonReturningTarget(call.Target) {
			continue
		}
		for id := range blocks {
			if id == call.SSAOperationID || strings.HasPrefix(id, call.SSAOperationID+"#ctx:") {
				nonReturning[id] = true
			}
		}
	}
	state := map[string]uint8{}
	var reachesRelease func(string) bool
	reachesRelease = func(node string) bool {
		if node == release.ssaID {
			return true
		}
		switch state[node] {
		case 1, 3:
			return false
		case 2:
			return true
		}
		if nonReturning[node] {
			state[node] = 3
			return false
		}
		state[node] = 1
		block := blocks[node]
		if contains(block.Actions, "panic") {
			state[node] = 3
			return false
		}
		next := adjacency[node]
		if len(next) == 0 || (block.Return && len(next) == 0) {
			state[node] = 3
			return false
		}
		for _, successor := range next {
			if !reachesRelease(successor) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesRelease(acquisition.ssaID)
}

func allFunctionPathsReachOperation(functionID, terminalID string, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call) bool {
	entry := ""
	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, function := range controlFlow.Functions {
		if function.ID == functionID {
			entry = function.SSAEntryBlock
			break
		}
	}
	if entry == "" {
		return false
	}
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[entry]; !ok {
		return false
	}
	if _, ok := blocks[terminalID]; !ok {
		return false
	}
	exits := map[string]bool{}
	for _, call := range calls {
		if call.Caller == functionID && isNonReturningTarget(call.Target) && call.SSAOperationID != "" {
			exits[call.SSAOperationID] = true
		}
	}
	adjacency := map[string][]string{}
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK {
			continue
		}
		if edge.Kind == "sequence" || edge.Kind == "successor" || edge.Kind == "branch.true" || edge.Kind == "branch.false" {
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	state := map[string]uint8{}
	var reachesTerminal func(string) bool
	reachesTerminal = func(node string) bool {
		if node == terminalID {
			return true
		}
		if state[node] == 1 || state[node] == 3 || exits[node] {
			return false
		}
		if state[node] == 2 {
			return true
		}
		state[node] = 1
		block := blocks[node]
		if block.Return || contains(block.Actions, "panic") || len(adjacency[node]) == 0 {
			state[node] = 3
			return false
		}
		for _, next := range adjacency[node] {
			if !reachesTerminal(next) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesTerminal(entry)
}

func handleReleaseSitesOnAllReturns(acquisition handleOperationNode, releases []handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, calls []goanalyzer.Call, dataFlow goanalyzer.DataFlowGraph) bool {
	if acquisition.ssaID == "" || len(releases) == 0 {
		return false
	}
	functionID := strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0]
	if functionID == "" {
		return false
	}
	terminals := make(map[string]bool, len(releases))
	for _, release := range releases {
		if release.ssaID == "" || !strings.HasPrefix(release.ssaID, functionID+"#ssa:") {
			return false
		}
		terminals[release.ssaID] = true
	}
	processExitNodes := map[string]bool{}
	nonReturningNodes := map[string]bool{}
	for _, call := range calls {
		if call.Caller == functionID && call.SSAOperationID != "" {
			if isProcessExitTarget(call.Target) {
				processExitNodes[call.SSAOperationID] = true
			}
			if isNonReturningTarget(call.Target) {
				nonReturningNodes[call.SSAOperationID] = true
			}
		}
	}

	blocks := make(map[string]goanalyzer.ControlFlowBlock)
	adjacency := make(map[string][]string)
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[acquisition.ssaID]; !ok {
		return false
	}
	for terminal := range terminals {
		if _, ok := blocks[terminal]; !ok {
			return false
		}
	}
	unsafeEdges := errorFailureEdges(acquisition, controlFlow, dataFlow)
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK || unsafeEdges[edge.From+"\x00"+edge.To] {
			continue
		}
		if edge.Kind == "sequence" || edge.Kind == "successor" || edge.Kind == "branch.true" || edge.Kind == "branch.false" {
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	for _, release := range releases {
		if release.callKind == "defer" && canReachAny(release.ssaID, processExitNodes, adjacency) {
			return false
		}
	}

	state := make(map[string]uint8)
	var reachesRelease func(string) bool
	reachesRelease = func(node string) bool {
		if terminals[node] {
			return true
		}
		switch state[node] {
		case 1, 3: // A reachable cycle or a previously unsafe continuation.
			return false
		case 2:
			return true
		}
		if nonReturningNodes[node] {
			state[node] = 3
			return false
		}
		state[node] = 1
		block := blocks[node]
		if block.Return || contains(block.Actions, "panic") {
			state[node] = 3
			return false
		}
		next := adjacency[node]
		if len(next) == 0 {
			state[node] = 3
			return false
		}
		for _, successor := range next {
			if !reachesRelease(successor) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesRelease(acquisition.ssaID)
}

func canReachAny(start string, targets map[string]bool, adjacency map[string][]string) bool {
	seen := map[string]bool{}
	queue := []string{start}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if seen[current] {
			continue
		}
		seen[current] = true
		if targets[current] {
			return true
		}
		queue = append(queue, adjacency[current]...)
	}
	return false
}

func isProcessExitTarget(target string) bool {
	if target == "os.Exit" || target == "syscall.Exit" {
		return true
	}
	return strings.HasPrefix(target, "log.Fatal") || strings.HasPrefix(target, "log.(*Logger).Fatal")
}

func isNonReturningTarget(target string) bool {
	return isProcessExitTarget(target) || target == "runtime.Goexit"
}

func transactionOutcomeResolution(acquisition handleOperationNode, outcomes []handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, callCoverage string, calls []goanalyzer.Call) string {
	if acquisition.ssaID == "" || controlFlow.Coverage != "complete" || callCoverage != "complete" {
		return "unknown"
	}
	functionID := strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0]
	localFunctions := map[string]bool{}
	for _, function := range controlFlow.Functions {
		localFunctions[function.ID] = true
	}
	for _, call := range calls {
		if call.Caller == functionID && localFunctions[call.Target] {
			return "unknown"
		}
	}
	for _, outcome := range outcomes {
		if outcome.ssaID == "" || !strings.HasPrefix(outcome.ssaID, functionID+"#ssa:") {
			return "unknown"
		}
	}
	return "exact"
}

// errorFailureEdges returns only the error-return branch guarded by an error
// value extracted from the specified operation result.
func errorFailureEdges(operation handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, dataFlow goanalyzer.DataFlowGraph) map[string]bool {
	unsafe := map[string]bool{}
	if operation.ssaID == "" {
		return unsafe
	}
	functionID := strings.SplitN(operation.ssaID, "#ssa:", 2)[0]
	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	errorValues := errorValuesForOperation(operation.ssaID, dataFlow)
	for _, edge := range controlFlow.Edges {
		if edge.Condition != "error_nil" && edge.Condition != "error_non_nil" {
			continue
		}
		block, ok := blocks[edge.From]
		if !ok || block.Kind != "ssa.If" {
			continue
		}
		conditionValues := map[string]bool{}
		for _, use := range dataFlow.Edges {
			if use.To == edge.From && use.Kind == "value.use" {
				conditionValues[use.From] = true
			}
		}
		guardsError := false
		for _, transform := range dataFlow.Edges {
			if transform.Kind == "value.transform" && errorValues[transform.From] && conditionValues[transform.To] {
				guardsError = true
			}
		}
		isFailureBranch := edge.Condition == "error_non_nil" && edge.Kind == "branch.true" ||
			edge.Condition == "error_nil" && edge.Kind == "branch.false"
		if guardsError && isFailureBranch {
			unsafe[edge.From+"\x00"+edge.To] = true
		}
	}
	return unsafe
}

func errorValuesForOperation(operationID string, dataFlow goanalyzer.DataFlowGraph) map[string]bool {
	errorValues := map[string]bool{}
	for _, definition := range dataFlow.Edges {
		if definition.From != operationID || definition.Kind != "value.definition" {
			continue
		}
		for _, extract := range dataFlow.Edges {
			if extract.From != definition.To || extract.Kind != "value.transform" {
				continue
			}
			for _, value := range dataFlow.Values {
				if value.ID == extract.To && strings.Contains(value.Type, "error") {
					errorValues[value.ID] = true
				}
			}
		}
	}
	return errorValues
}

func transactionWriteRollbackGuarantee(
	operation handleOperationNode,
	rollbacks []handleOperationNode,
	controlFlow goanalyzer.ControlFlowGraph,
	dataFlow goanalyzer.DataFlowGraph,
	calls []goanalyzer.Call,
) (string, bool) {
	if operation.ssaID == "" || len(errorValuesForOperation(operation.ssaID, dataFlow)) == 0 {
		return "unknown", false
	}
	if controlFlow.Coverage != "complete" {
		return "unknown", false
	}
	errorEdges := errorFailureEdges(operation, controlFlow, dataFlow)
	if len(errorEdges) == 0 {
		return "exact", false
	}
	functionID := strings.SplitN(operation.ssaID, "#ssa:", 2)[0]
	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	rollbackNodes := map[string]bool{}
	for _, rollback := range rollbacks {
		if rollback.ssaID == "" || !strings.HasPrefix(rollback.ssaID, functionID+"#ssa:") {
			return "unknown", false
		}
		rollbackNodes[rollback.ssaID] = true
	}
	if len(rollbackNodes) == 0 {
		return "exact", false
	}
	adjacency := map[string][]string{}
	for _, edge := range controlFlow.Edges {
		if _, ok := blocks[edge.From]; !ok {
			continue
		}
		if _, ok := blocks[edge.To]; !ok {
			continue
		}
		if edge.Kind == "sequence" || edge.Kind == "successor" || edge.Kind == "branch.true" || edge.Kind == "branch.false" {
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	nonReturning := map[string]bool{}
	for _, call := range calls {
		if call.Caller == functionID && isNonReturningTarget(call.Target) {
			nonReturning[call.SSAOperationID] = true
		}
	}
	state := map[string]uint8{}
	var reachesRollback func(string) bool
	reachesRollback = func(node string) bool {
		if rollbackNodes[node] {
			return true
		}
		if state[node] == 1 || state[node] == 3 || nonReturning[node] {
			return false
		}
		if state[node] == 2 {
			return true
		}
		state[node] = 1
		block, ok := blocks[node]
		if !ok || block.Return || contains(block.Actions, "panic") || len(adjacency[node]) == 0 {
			state[node] = 3
			return false
		}
		for _, successor := range adjacency[node] {
			if !reachesRollback(successor) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	for _, edge := range controlFlow.Edges {
		if !errorEdges[edge.From+"\x00"+edge.To] {
			continue
		}
		if !reachesRollback(edge.To) {
			return "exact", false
		}
	}
	return "exact", true
}

func countUnprovenResourceOperations(operations []handleOperationNode, proven map[string]bool) int {
	count := 0
	for _, operation := range operations {
		if operation.kind != "resource.acquire" && operation.kind != "resource.release" && operation.kind != "lock.acquire" && operation.kind != "lock.release" {
			continue
		}
		if !proven[operation.node] {
			count++
		}
	}
	return count
}

func transactionOutcomeAttemptedOnAllSuccessPaths(acquisition handleOperationNode, outcomes []handleOperationNode, controlFlow goanalyzer.ControlFlowGraph, dataFlow goanalyzer.DataFlowGraph, calls []goanalyzer.Call) bool {
	if acquisition.ssaID == "" || len(outcomes) == 0 {
		return false
	}
	functionID := strings.SplitN(acquisition.ssaID, "#ssa:", 2)[0]
	if functionID == "" {
		return false
	}
	terminals := map[string]bool{}
	for _, outcome := range outcomes {
		if outcome.ssaID == "" || !strings.HasPrefix(outcome.ssaID, functionID+"#ssa:") {
			return false
		}
		terminals[outcome.ssaID] = true
	}

	blocks := map[string]goanalyzer.ControlFlowBlock{}
	for _, block := range controlFlow.Blocks {
		if block.Function == functionID && strings.Contains(block.ID, "#ssa:") && !strings.Contains(block.ID, "#ctx:") {
			blocks[block.ID] = block
		}
	}
	if _, ok := blocks[acquisition.ssaID]; !ok {
		return false
	}
	for terminal := range terminals {
		if _, ok := blocks[terminal]; !ok {
			return false
		}
	}

	// Exclude only the error-return branch whose tested error value is derived
	// from this Begin result. That branch has no transaction to finalize.
	unsafeEdges := errorFailureEdges(acquisition, controlFlow, dataFlow)

	adjacency := map[string][]string{}
	for _, edge := range controlFlow.Edges {
		if _, fromOK := blocks[edge.From]; !fromOK {
			continue
		}
		if _, toOK := blocks[edge.To]; !toOK || unsafeEdges[edge.From+"\x00"+edge.To] {
			continue
		}
		if edge.Kind == "sequence" || edge.Kind == "successor" || edge.Kind == "branch.true" || edge.Kind == "branch.false" {
			adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		}
	}
	processExitNodes := map[string]bool{}
	nonReturningNodes := map[string]bool{}
	for _, call := range calls {
		if call.Caller == functionID && call.SSAOperationID != "" {
			if isProcessExitTarget(call.Target) {
				processExitNodes[call.SSAOperationID] = true
			}
			if isNonReturningTarget(call.Target) {
				nonReturningNodes[call.SSAOperationID] = true
			}
		}
	}
	for _, outcome := range outcomes {
		if outcome.callKind == "defer" && canReachAny(outcome.ssaID, processExitNodes, adjacency) {
			return false
		}
	}
	state := map[string]uint8{}
	var reachesOutcome func(string) bool
	reachesOutcome = func(node string) bool {
		if terminals[node] {
			return true
		}
		if state[node] == 1 || state[node] == 3 {
			return false
		}
		if state[node] == 2 {
			return true
		}
		if nonReturningNodes[node] {
			state[node] = 3
			return false
		}
		state[node] = 1
		block := blocks[node]
		if block.Return || contains(block.Actions, "panic") {
			state[node] = 3
			return false
		}
		next := adjacency[node]
		if len(next) == 0 {
			state[node] = 3
			return false
		}
		for _, successor := range next {
			if !reachesOutcome(successor) {
				state[node] = 3
				return false
			}
		}
		state[node] = 2
		return true
	}
	return reachesOutcome(acquisition.ssaID)
}

func isTupleValueType(typeName string) bool {
	return strings.HasPrefix(typeName, "(") && strings.HasSuffix(typeName, ")") && strings.Contains(typeName, ",")
}

func semanticCallSiteKey(file string, line, column int, caller, target string) string {
	return fmt.Sprintf("%s:%d:%d:%s:%s", file, line, column, caller, target)
}

func unique(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	values = append([]string(nil), values...)
	sort.Strings(values)
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
