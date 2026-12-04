package classification

import (
	"strings"
	"testing"

	"github.com/kimata1007/codepolicy/pkg/model"
)

func TestDecodeRejectsUnknownAndTrailingFields(t *testing.T) {
	for _, input := range []string{
		`{"version":"1","classifications":[],"unexpected":true}`,
		`{"version":"1","classifications":[]} {}`,
		`{"version":"1","version":"1","classifications":[]}`,
	} {
		if _, err := Decode([]byte(input)); err == nil {
			t.Fatalf("Decode(%s) succeeded, want an error", input)
		}
	}
}

func TestDecodeEnforcesConfigSizeLimit(t *testing.T) {
	if _, err := Decode([]byte(strings.Repeat(" ", maxConfigBytes+1))); err == nil {
		t.Fatal("Decode() succeeded for an oversized classification config")
	}
}

func TestApplyWritesDeclaredClassificationAndEvidence(t *testing.T) {
	source := classificationTestModel()
	config := Config{
		Version: ConfigVersion,
		Classifications: []Declaration{{
			Selector: Selector{Kind: "package", Name: "example.com/app/domain"},
			Values:   map[string]string{"component": "orders", "layer": "domain"},
		}},
	}
	got, err := Apply(source, config)
	if err != nil {
		t.Fatal(err)
	}
	if source.Nodes["node:domain"].Attributes["codepolicy"] != nil {
		t.Fatal("Apply() mutated the source model")
	}
	node := got.Nodes["node:domain"]
	if node.Attributes["codepolicy"]["layer"] != "domain" || node.Attributes["codepolicy"]["component"] != "orders" {
		t.Fatalf("node classifications = %#v", node.Attributes["codepolicy"])
	}
	if len(got.Facts) != 2 || len(node.EvidenceIDs) != 2 {
		t.Fatalf("facts=%#v evidence_ids=%#v; want one declaration fact and evidence per classification", got.Facts, node.EvidenceIDs)
	}
	for _, fact := range got.Facts {
		if fact.Kind != "classification.declared" || fact.Provenance != "declared" || fact.Certainty != "exact" || fact.Subject != node.ID || len(fact.EvidenceIDs) != 1 {
			t.Fatalf("classification fact = %#v", fact)
		}
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("classified model is invalid: %v", err)
	}
}

func TestApplyRejectsConflictingAndAmbiguousClassifications(t *testing.T) {
	t.Run("conflict", func(t *testing.T) {
		config := Config{Version: ConfigVersion, Classifications: []Declaration{
			{Selector: Selector{ID: "node:domain"}, Values: map[string]string{"layer": "domain"}},
			{Selector: Selector{ID: "node:domain"}, Values: map[string]string{"layer": "persistence"}},
		}}
		if _, err := Apply(classificationTestModel(), config); err == nil || !strings.Contains(err.Error(), "classification conflict") {
			t.Fatalf("Apply() error = %v, want classification conflict", err)
		}
	})
	t.Run("ambiguous selector", func(t *testing.T) {
		source := classificationTestModel()
		source.Nodes["node:storage"] = model.Node{ID: "node:storage", Kind: "package", Name: "example.com/app/storage", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}}
		config := Config{Version: ConfigVersion, Classifications: []Declaration{{Selector: Selector{Kind: "package"}, Values: map[string]string{"layer": "domain"}}}}
		if _, err := Apply(source, config); err == nil || !strings.Contains(err.Error(), "matches 2") {
			t.Fatalf("Apply() error = %v, want ambiguous selector error", err)
		}
	})
}

func TestApplyRejectsInvalidConfig(t *testing.T) {
	config := Config{Version: ConfigVersion, Classifications: []Declaration{{Selector: Selector{ID: "node:missing"}, Values: map[string]string{"layer": "domain"}}}}
	if _, err := Apply(classificationTestModel(), config); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Apply() error = %v, want unmatched selector error", err)
	}
	config.Version = "2"
	if _, err := Apply(classificationTestModel(), config); err == nil || !strings.Contains(err.Error(), "unsupported classification config version") {
		t.Fatalf("Apply() error = %v, want unsupported version error", err)
	}
}

func TestApplyResolvesHTTPContractWhenDestinationAndHandlerComponentsMatch(t *testing.T) {
	source := communicationTestModel()
	config := Config{Version: ConfigVersion, Classifications: []Declaration{
		{Selector: Selector{ID: "node:request"}, Values: map[string]string{"destination_component": "orders"}},
		{Selector: Selector{ID: "node:handler"}, Values: map[string]string{"component": "orders"}},
	}}
	got, err := Apply(source, config)
	if err != nil {
		t.Fatal(err)
	}
	var communication *model.Fact
	for index := range got.Facts {
		fact := &got.Facts[index]
		if fact.Kind == "component.communication" {
			communication = fact
		}
	}
	if communication == nil || communication.Certainty != "exact" || !contains(communication.Related, "node:route") ||
		communication.Attributes["codepolicy"]["reason"] != "declared_destination_component" {
		t.Fatalf("communication fact = %#v; want exact classified client-to-route contract", communication)
	}
	if len(communication.EvidenceIDs) < 4 {
		t.Fatalf("communication evidence = %#v; want request, route, and both declarations", communication.EvidenceIDs)
	}
	var linked bool
	for _, edge := range got.Edges {
		if edge.Kind == "references" && edge.From == "node:request" && edge.To == "node:route" && edge.Certainty == "exact" {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("edges = %#v; want exact request-to-route contract edge", got.Edges)
	}
	for _, coverage := range got.Coverage {
		if coverage.Feature == "component_communication" && coverage.UnresolvedCount != 0 {
			t.Fatalf("component communication coverage = %#v; want resolved request count", coverage)
		}
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("classified communication model is invalid: %v", err)
	}
}

func TestApplyDoesNotResolveHTTPContractAcrossDifferentComponents(t *testing.T) {
	config := Config{Version: ConfigVersion, Classifications: []Declaration{
		{Selector: Selector{ID: "node:request"}, Values: map[string]string{"destination_component": "billing"}},
		{Selector: Selector{ID: "node:handler"}, Values: map[string]string{"component": "orders"}},
	}}
	got, err := Apply(communicationTestModel(), config)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range got.Facts {
		if fact.Kind == "component.communication" && fact.Certainty == "exact" {
			t.Fatalf("communication fact = %#v; mismatched components must remain unresolved", fact)
		}
	}
}

func communicationTestModel() model.Model {
	requestEvidence, _ := model.StableID("evidence", "test", "request")
	routeEvidence, _ := model.StableID("evidence", "test", "route")
	requestFactID, _ := model.StableID("fact", "network.request", "node:request", "extracted", "exact", "request")
	routeFactID, _ := model.StableID("fact", "api.route", "node:route", "extracted", "exact", "route")
	communicationID, _ := model.StableID("fact", "component.communication", "node:request", "derived", "possible", "request")
	edgeID, _ := model.StableID("edge", "references", "node:request", "node:route", "derived", "possible", "candidate")
	return model.Model{
		Metadata: model.Metadata{
			SchemaVersion: model.SchemaVersion, Generator: model.Generator{Name: "test", Version: "1"},
			Repository: model.Repository{Root: "."}, Languages: []string{"go"}, AnalysisConditions: map[string]any{},
		},
		Nodes: map[string]model.Node{
			"node:request": {ID: "node:request", Kind: "operation", Name: "network.request", Language: "go", Attributes: map[string]map[string]any{
				"codepolicy": {"destination": "api.example.com", "destination_resolution": "exact", "request_method": "GET", "request_path": "/v1", "request_resolution": "exact"},
			}, EvidenceIDs: []string{requestEvidence}},
			"node:route": {ID: "node:route", Kind: "operation", Name: "api.route", Language: "go", Attributes: map[string]map[string]any{
				"codepolicy": {"method": "GET", "path": "/v1", "resolution": "exact"},
			}, EvidenceIDs: []string{routeEvidence}},
			"node:handler": {ID: "node:handler", Kind: "function", Name: "Handle", Language: "go", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}},
		},
		Edges: []model.Edge{{ID: edgeID, Kind: "references", From: "node:request", To: "node:route", Provenance: "derived", Certainty: "possible", EvidenceIDs: []string{requestEvidence, routeEvidence}, Attributes: map[string]map[string]any{"codepolicy": {"method": "GET", "path": "/v1"}}}},
		Facts: []model.Fact{
			{ID: requestFactID, Kind: "network.request", Subject: "node:request", Related: []string{}, Provenance: "extracted", Certainty: "exact", EvidenceIDs: []string{requestEvidence}, Attributes: map[string]map[string]any{"codepolicy": {"destination": "api.example.com", "destination_resolution": "exact", "request_method": "GET", "request_path": "/v1", "request_resolution": "exact"}}},
			{ID: routeFactID, Kind: "api.route", Subject: "node:route", Related: []string{"node:handler"}, Provenance: "extracted", Certainty: "exact", EvidenceIDs: []string{routeEvidence}, Attributes: map[string]map[string]any{"codepolicy": {"method": "GET", "path": "/v1", "resolution": "exact"}}},
			{ID: communicationID, Kind: "component.communication", Subject: "node:request", Related: []string{"node:route"}, Provenance: "derived", Certainty: "possible", EvidenceIDs: []string{requestEvidence, routeEvidence}, Attributes: map[string]map[string]any{"codepolicy": {"resolution": "possible", "reason": "destination_service_unmapped", "method": "GET", "path": "/v1"}}},
		},
		Evidence: map[string]model.Evidence{
			requestEvidence: {ID: requestEvidence, Kind: "source.operation", Extractor: "test"},
			routeEvidence:   {ID: routeEvidence, Kind: "source.api_route", Extractor: "test"},
		},
		Coverage: []model.Coverage{
			{Feature: "component_communication", Scope: "repository", Status: "partial", ReasonCode: "component_communication_partial", Reason: "destination component is not yet mapped", UnresolvedCount: 1},
			{Feature: "api_contracts", Scope: "repository", Status: "partial", ReasonCode: "api_contracts_partial", Reason: "some API contracts are unresolved", UnresolvedCount: 1},
		},
		Diagnostics: []model.Diagnostic{},
	}
}

func classificationTestModel() model.Model {
	return model.Model{
		Metadata: model.Metadata{
			SchemaVersion:      model.SchemaVersion,
			Generator:          model.Generator{Name: "test", Version: "1"},
			Repository:         model.Repository{Root: "."},
			Languages:          []string{"go"},
			AnalysisConditions: map[string]any{},
		},
		Nodes: map[string]model.Node{
			"node:domain": {ID: "node:domain", Kind: "package", Name: "example.com/app/domain", Language: "go", Attributes: map[string]map[string]any{}, EvidenceIDs: []string{}},
		},
		Edges: []model.Edge{}, Facts: []model.Fact{}, Evidence: map[string]model.Evidence{},
		Coverage: []model.Coverage{}, Diagnostics: []model.Diagnostic{},
	}
}
