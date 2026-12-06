package openapi

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kimata1007/codepolicy/pkg/model"
)

func TestLoadExtractsOpenAPIOperations(t *testing.T) {
	root := t.TempDir()
	writeDocument(t, root, "api/openapi.yaml", `openapi: 3.0.3
info:
  title: Example
  version: 1.0.0
paths:
  /health:
    get:
      operationId: getHealth
      responses:
        "204":
          description: healthy
  /users/{id}:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                id:
                  type: string
              required: [id]
      responses:
        "200":
          description: updated
          content:
            application/json:
              schema:
                type: object
                properties:
                  status:
                    type: string
                required: [status]
`)

	got, found, err := Load(root, testMetadata())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !found {
		t.Fatal("Load() found = false, want true")
	}
	if got.Metadata.SchemaVersion != model.SchemaVersion {
		t.Fatalf("schema version = %q, want %q", got.Metadata.SchemaVersion, model.SchemaVersion)
	}
	if len(got.Facts) != 2 {
		t.Fatalf("facts = %d, want 2", len(got.Facts))
	}
	if got.Coverage[0].Feature != "api_contracts" || got.Coverage[0].Status != "complete" {
		t.Fatalf("coverage = %#v, want complete api_contracts coverage", got.Coverage)
	}

	operations := map[string]map[string]any{}
	for _, fact := range got.Facts {
		attributes := fact.Attributes["codepolicy"]
		key := attributes["method"].(string) + " " + attributes["path"].(string)
		operations[key] = attributes
	}
	if operations["GET /health"]["operation_id"] != "getHealth" {
		t.Fatalf("GET /health operation id = %#v, want getHealth", operations["GET /health"]["operation_id"])
	}
	if operations["POST /users/{id}"]["request_schema_present"] != true {
		t.Fatal("POST /users/{id} request schema was not detected")
	}
	if operations["POST /users/{id}"]["response_schema_present"] != true {
		t.Fatal("POST /users/{id} response schema was not detected")
	}
	if operations["POST /users/{id}"]["request_schema_resolution"] != "exact" {
		t.Fatalf("request schema resolution = %#v, want exact", operations["POST /users/{id}"]["request_schema_resolution"])
	}
	requestSchema := operations["POST /users/{id}"]["request_schema"].(map[string]any)
	if requestSchema["type"] != "object" || requestSchema["required"].([]string)[0] != "id" {
		t.Fatalf("normalized request schema = %#v", requestSchema)
	}
	responseSchemas := operations["POST /users/{id}"]["response_schemas"].([]map[string]any)
	if len(responseSchemas) != 1 || responseSchemas[0]["status"] != "200" {
		t.Fatalf("response schemas = %#v, want one 200 schema", responseSchemas)
	}
	responseSchema := responseSchemas[0]["schema"].(map[string]any)
	if responseSchema["type"] != "object" || responseSchema["required"].([]string)[0] != "status" {
		t.Fatalf("normalized response schema = %#v", responseSchema)
	}
}

func TestLoadPreservesPartialCoverageForMalformedNamedDocument(t *testing.T) {
	root := t.TempDir()
	writeDocument(t, root, "openapi.yaml", "openapi: [\n")

	got, found, err := Load(root, testMetadata())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !found {
		t.Fatal("Load() found = false, want true for a malformed named OpenAPI document")
	}
	if len(got.Coverage) != 1 || got.Coverage[0].Status != "partial" {
		t.Fatalf("coverage = %#v, want partial api_contracts coverage", got.Coverage)
	}
	if len(got.Coverage[0].EvidenceIDs) == 0 {
		t.Fatal("partial coverage has no evidence IDs")
	}
	if len(got.Diagnostics) != 1 || got.Diagnostics[0].Code != "openapi_document_invalid" {
		t.Fatalf("diagnostics = %#v, want openapi_document_invalid", got.Diagnostics)
	}
}

func TestLoadIgnoresExcludedDirectories(t *testing.T) {
	root := t.TempDir()
	writeDocument(t, root, "node_modules/pkg/openapi.yaml", `openapi: 3.0.3
info: {title: ignored, version: "1"}
paths: {}
`)

	got, found, err := Load(root, testMetadata())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if found {
		t.Fatalf("Load() found = true, model = %#v", got)
	}
}

func testMetadata() model.Metadata {
	return model.Metadata{
		Generator:          model.Generator{Name: "test", Version: "1"},
		Repository:         model.Repository{Root: "."},
		Languages:          []string{"openapi"},
		AnalysisConditions: map[string]any{},
	}
}

func writeDocument(t *testing.T, root, name, contents string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func TestLoadResolvesLocalSchemaReferences(t *testing.T) {
	root := t.TempDir()
	writeDocument(t, root, "openapi.yaml", `openapi: 3.0.3
info: {title: Example, version: "1"}
paths:
  /users:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/User"
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/User"
components:
  schemas:
    User:
      type: object
      properties:
        id: {type: string}
`)

	got, found, err := Load(root, testMetadata())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !found || len(got.Facts) != 1 {
		t.Fatalf("Load() found=%v facts=%d, want one operation", found, len(got.Facts))
	}
	attributes := got.Facts[0].Attributes["codepolicy"]
	if attributes["request_schema_resolution"] != "exact" || attributes["response_schema_resolution"] != "exact" {
		t.Fatalf("schema resolutions = request %#v response %#v, want exact", attributes["request_schema_resolution"], attributes["response_schema_resolution"])
	}
	requestSchema, ok := attributes["request_schema"].(map[string]any)
	if !ok || requestSchema["type"] != "object" {
		t.Fatalf("request schema = %#v, want resolved object schema", attributes["request_schema"])
	}
	properties, ok := requestSchema["properties"].(map[string]any)
	if !ok || properties["id"] == nil {
		t.Fatalf("request schema properties = %#v, want id property", requestSchema["properties"])
	}
}
func TestLoadKeepsUnsupportedSchemaReferencesUnresolved(t *testing.T) {
	tests := []struct {
		name, schema string
	}{
		{name: "external reference", schema: `$ref: "https://schemas.example/User.json"`},
		{name: "recursive local reference", schema: `type: object
              properties:
                child:
                  $ref: "#/components/schemas/User"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			document := `openapi: 3.0.3
info: {title: Example, version: "1"}
paths:
  /users:
    post:
      requestBody:
        content:
          application/json:
            schema:
              ` + test.schema + `
      responses:
        "204":
          description: ok
components:
  schemas:
    User:
      type: object
      properties:
        child:
          $ref: "#/components/schemas/User"
`
			writeDocument(t, root, "openapi.yaml", document)
			got, found, err := Load(root, testMetadata())
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if !found || len(got.Facts) != 1 {
				t.Fatalf("Load() found=%v facts=%d, want one operation", found, len(got.Facts))
			}
			attributes := got.Facts[0].Attributes["codepolicy"]
			if attributes["request_schema_resolution"] != "unresolved" {
				t.Fatalf("request schema resolution = %#v, want unresolved", attributes["request_schema_resolution"])
			}
		})
	}
}
