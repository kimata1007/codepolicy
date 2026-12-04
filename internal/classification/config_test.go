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
