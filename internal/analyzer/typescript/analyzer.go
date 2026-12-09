// Package typescript extracts TypeScript syntax, types, symbols, and module
// dependencies through the local TypeScript compiler API.
package typescript

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultTimeout  = 90 * time.Second
	maxTimeout      = 5 * time.Minute
	defaultMaxBytes = 32 << 20
	defaultHeapMiB  = 2048
)

//go:embed bridge.js
var bridgeFS embed.FS

type Options struct {
	Root      string
	Configs   []string
	Node      string
	Timeout   time.Duration
	MaxOutput int64
	HeapMiB   int
}

type Analysis struct {
	Files                []File               `json:"files"`
	Declarations         []Declaration        `json:"declarations"`
	Dependencies         []Dependency         `json:"dependencies"`
	Calls                []Call               `json:"calls"`
	ControlFlowFunctions []ControlFunction    `json:"control_flow_functions"`
	ControlFlowBlocks    []ControlBlock       `json:"control_flow_blocks"`
	ControlFlowEdges     []ControlEdge        `json:"control_flow_edges"`
	DataFlowValues       []DataFlowValue      `json:"data_flow_values"`
	DataFlowEdges        []DataFlowEdge       `json:"data_flow_edges"`
	SemanticOperations   []SemanticOperation  `json:"semantic_operations"`
	ObjectConstructions  []ObjectConstruction `json:"object_constructions"`
	CredentialLiterals   []CredentialLiteral  `json:"credential_literals"`
	Diagnostics          []Diagnostic         `json:"diagnostics"`
	Syntax               string               `json:"syntax_coverage"`
	Types                string               `json:"types_coverage"`
	DependenciesCoverage string               `json:"dependencies_coverage"`
	CallCoverage         string               `json:"call_coverage"`
	ControlFlowCoverage  string               `json:"control_flow_coverage"`
	DataFlowCoverage     string               `json:"data_flow_coverage"`
}

type File struct {
	Path      string `json:"path"`
	Config    string `json:"config"`
	LineCount int    `json:"line_count"`
}

type Declaration struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Type     string `json:"type"`
	Exported bool   `json:"exported"`
}

type Dependency struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Specifier  string `json:"specifier"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Resolution string `json:"resolution"`
}

type Diagnostic struct {
	Code    string `json:"code"`
	Feature string `json:"feature"`
	Path    string `json:"path"`
	Line    int    `json:"line"`
}

type Call struct {
	Caller                  string `json:"caller"`
	Target                  string `json:"target"`
	Kind                    string `json:"kind"`
	DispatchKind            string `json:"dispatch_kind"`
	Interface               string `json:"interface_name"`
	ControlFlowBlock        string `json:"control_flow_block"`
	GuardResolution         string `json:"guard_resolution,omitempty"`
	GuardSuccessBranch      string `json:"guard_success_branch,omitempty"`
	ResultStatus            string `json:"result_status"`
	RetryLoopResolution     string `json:"retry_loop_resolution,omitempty"`
	ErrorHandlingResolution string `json:"error_handling_resolution,omitempty"`
	ErrorHandlerFunction    string `json:"error_handler_function,omitempty"`
	Resolution              string `json:"resolution"`
	File                    string `json:"file"`
	Line                    int    `json:"line"`
	Column                  int    `json:"column"`
}

type ObjectConstruction struct {
	Caller                        string `json:"caller"`
	TypeDeclarationID             string `json:"type_declaration_id"`
	TypeName                      string `json:"type_name"`
	Operation                     string `json:"operation"`
	Kind                          string `json:"kind"`
	Creator                       string `json:"creator"`
	FactoryTarget                 string `json:"factory_target"`
	CreatorOwnerTypeDeclarationID string `json:"creator_owner_type_declaration_id"`
	CreatorStatic                 bool   `json:"creator_static"`
	FactoryOwnerTypeDeclarationID string `json:"factory_owner_type_declaration_id"`
	FactoryStatic                 bool   `json:"factory_static"`
	Resolution                    string `json:"resolution"`
	File                          string `json:"file"`
	Line                          int    `json:"line"`
	Column                        int    `json:"column"`
}

type ControlFunction struct {
	ID         string `json:"id"`
	EntryBlock string `json:"entry_block"`
	ExitBlock  string `json:"exit_block"`
}

type ControlBlock struct {
	ID       string `json:"id"`
	Function string `json:"function"`
	Kind     string `json:"kind"`
	File     string `json:"file"`
	Line     int    `json:"line"`
}

type ControlEdge struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Kind      string `json:"kind"`
	Condition string `json:"condition"`
}

type DataFlowValue struct {
	ID       string `json:"id"`
	Function string `json:"function"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Type     string `json:"type"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
}

type DataFlowEdge struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Kind      string `json:"kind"`
	Certainty string `json:"certainty"`
}

// SemanticOperation is a conservatively recognized library or runtime effect.
type SemanticOperation struct {
	Kind                             string         `json:"kind"`
	Caller                           string         `json:"caller"`
	Target                           string         `json:"target"`
	Module                           string         `json:"module"`
	Symbol                           string         `json:"symbol"`
	Resolution                       string         `json:"resolution"`
	Destination                      string         `json:"destination"`
	DestinationResolution            string         `json:"destination_resolution"`
	RequestMethod                    string         `json:"request_method"`
	RequestScheme                    string         `json:"request_scheme"`
	RequestSchemeResolution          string         `json:"request_scheme_resolution"`
	RequestResolution                string         `json:"request_resolution"`
	RequestPath                      string         `json:"request_path"`
	RequestTimeoutNanos              int64          `json:"request_timeout_ns"`
	RequestTimeoutResolution         string         `json:"request_timeout_resolution"`
	CancellationResolution           string         `json:"cancellation_resolution"`
	RetryCallback                    string         `json:"retry_callback,omitempty"`
	RetryCallbackResolution          string         `json:"retry_callback_resolution,omitempty"`
	RetryLimitResolution             string         `json:"retry_limit_resolution,omitempty"`
	CircuitBreakerCallback           string         `json:"circuit_breaker_callback,omitempty"`
	CircuitBreakerCallbackResolution string         `json:"circuit_breaker_callback_resolution,omitempty"`
	Handler                          string         `json:"handler"`
	RequestSchema                    map[string]any `json:"request_schema"`
	RequestSchemaResolution          string         `json:"request_schema_resolution"`
	ResponseSchema                   map[string]any `json:"response_schema"`
	ResponseSchemaResolution         string         `json:"response_schema_resolution"`
	ResponseStatus                   int64          `json:"response_status"`
	ResponseStatusResolution         string         `json:"response_status_resolution"`
	ResourcePath                     string         `json:"resource_path"`
	ResourceResolution               string         `json:"resource_resolution"`
	ResourceHandle                   string         `json:"resource_handle,omitempty"`
	ResourceHandleResolution         string         `json:"resource_handle_resolution,omitempty"`
	ResourceReleaseObserved          bool           `json:"resource_release_observed,omitempty"`
	ResourceReleaseGuarantee         string         `json:"resource_release_guarantee,omitempty"`
	DurationNanos                    int64          `json:"duration_ns"`
	DurationResolution               string         `json:"duration_resolution"`
	Enabled                          bool           `json:"enabled"`
	SettingResolution                string         `json:"setting_resolution"`
	ControlFlowBlock                 string         `json:"control_flow_block"`
	InputValues                      []string       `json:"input_values"`
	Operator                         string         `json:"operator,omitempty"`
	LeftType                         string         `json:"left_type,omitempty"`
	RightType                        string         `json:"right_type,omitempty"`
	ResultType                       string         `json:"result_type,omitempty"`
	TypeResolution                   string         `json:"type_resolution,omitempty"`
	OwnerType                        string         `json:"owner_type,omitempty"`
	OwnerTypeResolution              string         `json:"owner_type_resolution,omitempty"`
	Field                            string         `json:"field,omitempty"`
	Writer                           string         `json:"writer,omitempty"`
	DatabaseHandle                   string         `json:"database_handle,omitempty"`
	DatabaseHandleResolution         string         `json:"database_handle_resolution,omitempty"`
	DatabaseHandleType               string         `json:"database_handle_type,omitempty"`
	DatabaseHandleTypeResolution     string         `json:"database_handle_type_resolution,omitempty"`
	DatabaseTable                    string         `json:"database_table,omitempty"`
	DatabaseTableResolution          string         `json:"database_table_resolution,omitempty"`
	DatabaseQueryInputs              []string       `json:"database_query_inputs,omitempty"`
	DatabaseQueryResolution          string         `json:"database_query_resolution,omitempty"`
	DatabaseTimeoutNanos             int64          `json:"database_timeout_ns,omitempty"`
	DatabaseTimeoutResolution        string         `json:"database_timeout_resolution,omitempty"`
	LockMode                         string         `json:"lock_mode,omitempty"`
	LockCallback                     string         `json:"lock_callback,omitempty"`
	LockCallbackResolution           string         `json:"lock_callback_resolution,omitempty"`
	OutcomeAttemptGuarantee          string         `json:"outcome_attempt_guarantee,omitempty"`
	OutcomeAttemptResolution         string         `json:"outcome_attempt_resolution,omitempty"`
	RollbackOnErrorGuarantee         string         `json:"rollback_on_error_guarantee,omitempty"`
	RollbackOnErrorResolution        string         `json:"rollback_on_error_resolution,omitempty"`
	File                             string         `json:"file"`
	Line                             int            `json:"line"`
	Column                           int            `json:"column"`
}

type CredentialLiteral struct {
	Declaration string `json:"declaration"`
	Name        string `json:"name"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
}

type bridgeRequest struct {
	Root    string   `json:"root"`
	Configs []string `json:"configs"`
}

type boundedBuffer struct {
	buffer bytes.Buffer
	limit  int64
}

func (b *boundedBuffer) Write(value []byte) (int, error) {
	if int64(b.buffer.Len()+len(value)) > b.limit {
		return 0, errors.New("TypeScript analyzer output limit exceeded")
	}
	return b.buffer.Write(value)
}

// Analyze runs the compiler API against source selected by tsconfig files.
// It never runs package scripts, generators, application code, or dependency
// installation commands. The TypeScript module must already be available to
// Node.js in the project or through NODE_PATH.
func Analyze(ctx context.Context, options Options) (Analysis, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(options.Root) == "" || len(options.Configs) == 0 {
		return Analysis{}, errors.New("repository root and at least one TypeScript config are required")
	}
	root, err := filepath.Abs(options.Root)
	if err != nil {
		return Analysis{}, fmt.Errorf("resolve repository root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return Analysis{}, fmt.Errorf("resolve repository root: %w", err)
	}
	node := options.Node
	if node == "" {
		node = "node"
	}
	timeout := options.Timeout
	if timeout <= 0 || timeout > maxTimeout {
		timeout = defaultTimeout
	}
	maxOutput := options.MaxOutput
	if maxOutput <= 0 || maxOutput > defaultMaxBytes {
		maxOutput = defaultMaxBytes
	}
	bridge, err := bridgeFS.ReadFile("bridge.js")
	if err != nil {
		return Analysis{}, errors.New("read embedded TypeScript analyzer")
	}
	bridgeFile, err := os.CreateTemp("", "codepolicy-typescript-*.cjs")
	if err != nil {
		return Analysis{}, fmt.Errorf("prepare TypeScript analyzer: %w", err)
	}
	bridgePath := bridgeFile.Name()
	defer os.Remove(bridgePath)
	if _, err := bridgeFile.Write(bridge); err != nil {
		bridgeFile.Close()
		return Analysis{}, fmt.Errorf("write TypeScript analyzer: %w", err)
	}
	if err := bridgeFile.Close(); err != nil {
		return Analysis{}, fmt.Errorf("close TypeScript analyzer: %w", err)
	}
	request, err := json.Marshal(bridgeRequest{Root: root, Configs: options.Configs})
	if err != nil {
		return Analysis{}, errors.New("encode TypeScript analyzer request")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(ctx, node, bridgePath)
	command.Dir = root
	command.Stdin = bytes.NewReader(request)
	output := &boundedBuffer{limit: maxOutput}
	command.Stdout = output
	stderr := &boundedBuffer{limit: 1 << 20}
	command.Stderr = stderr
	command.Env = childEnvironment(os.Environ(), options.HeapMiB)
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return Analysis{}, fmt.Errorf("TypeScript analysis exceeded its deadline")
		}
		message := strings.TrimSpace(stderr.buffer.String())
		if message == "" {
			return Analysis{}, fmt.Errorf("TypeScript compiler API failed: %w", err)
		}
		if len(message) > 2048 {
			message = message[:2048]
		}
		return Analysis{}, fmt.Errorf("TypeScript compiler API failed: %s", message)
	}
	decoder := json.NewDecoder(io.LimitReader(bytes.NewReader(output.buffer.Bytes()), maxOutput))
	decoder.DisallowUnknownFields()
	var result Analysis
	if err := decoder.Decode(&result); err != nil {
		return Analysis{}, errors.New("decode TypeScript compiler API result")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Analysis{}, errors.New("TypeScript compiler API returned trailing data")
	}
	if result.Syntax == "" || result.Types == "" || result.DependenciesCoverage == "" || result.CallCoverage == "" || result.ControlFlowCoverage == "" || result.DataFlowCoverage == "" {
		return Analysis{}, errors.New("TypeScript compiler API returned incomplete coverage metadata")
	}
	return result, nil
}

func childEnvironment(environment []string, heapMiB int) []string {
	if heapMiB <= 0 || heapMiB > defaultHeapMiB {
		heapMiB = defaultHeapMiB
	}
	result := make([]string, 0, len(environment)+1)
	for _, item := range environment {
		if !strings.HasPrefix(item, "NODE_OPTIONS=") {
			result = append(result, item)
		}
	}
	return append(result, fmt.Sprintf("NODE_OPTIONS=--max-old-space-size=%d", heapMiB))
}
