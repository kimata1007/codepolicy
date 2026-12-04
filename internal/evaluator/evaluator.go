// Package evaluator evaluates validated System Models with OPA and validates
// the policy result contract.
package evaluator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kimata1007/codepolicy/internal/manifest"
	"github.com/kimata1007/codepolicy/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

const (
	StatusPass               = "PASS"
	StatusFail               = "FAIL"
	StatusUnknown            = "UNKNOWN"
	StatusError              = "ERROR"
	DefaultEvaluationTimeout = 5 * time.Second
	MaxEvaluationTimeout     = 30 * time.Second
	DefaultMaxInputBytes     = 64 << 20
	MaxFindingCount          = 10_000
)

var unsafeBuiltins = map[string]struct{}{
	"http.send":          {},
	"net.lookup_ip_addr": {},
	"opa.runtime":        {},
	"time.now_ns":        {},
	"rand.intn":          {},
	"json.match_schema":  {},
	"json.verify_schema": {},
}

type Result struct {
	PolicyID            string               `json:"policy_id"`
	Status              string               `json:"status"`
	Violations          []Finding            `json:"violations"`
	Unknowns            []Finding            `json:"unknowns"`
	CoverageDiagnostics []CoverageDiagnostic `json:"coverage_diagnostics"`
	Error               string               `json:"error,omitempty"`
}

type Finding struct {
	Message  string           `json:"message"`
	Subject  string           `json:"subject"`
	Related  []string         `json:"related,omitempty"`
	Evidence []model.Evidence `json:"evidence,omitempty"`
	Reason   string           `json:"reason,omitempty"`
}

type CoverageDiagnostic struct {
	Feature string `json:"feature"`
	Scope   string `json:"scope"`
	ScopeID string `json:"scope_id,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
}

// Limits bounds the amount of input and time accepted for one policy. The
// maximum timeout is capped to keep caller configuration from disabling the
// evaluator's deadline.
type Limits struct {
	EvaluationTimeout time.Duration
	MaxInputBytes     int
}

// DefaultLimits returns the evaluator's conservative per-policy limits.
func DefaultLimits() Limits {
	return Limits{EvaluationTimeout: DefaultEvaluationTimeout, MaxInputBytes: DefaultMaxInputBytes}
}

// Evaluate prepares a Rego v1 query, evaluates it against the whole validated
// model, checks the finding references and required coverage, then determines
// the policy status. A non-nil context deadline also bounds preparation and
// evaluation.
func Evaluate(ctx context.Context, policy manifest.Policy, system model.Model) Result {
	return EvaluateWithLimits(ctx, policy, system, DefaultLimits())
}

// EvaluateWithLimits evaluates with caller-selected limits within the hard
// ceilings enforced by the evaluator.
func EvaluateWithLimits(ctx context.Context, policy manifest.Policy, system model.Model, limits Limits) Result {
	result := Result{
		PolicyID: policy.Manifest.ID, Status: StatusError,
		Violations: []Finding{}, Unknowns: []Finding{}, CoverageDiagnostics: []CoverageDiagnostic{},
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limits.EvaluationTimeout <= 0 || limits.EvaluationTimeout > MaxEvaluationTimeout {
		result.Error = fmt.Sprintf("evaluation timeout must be between 1ns and %s", MaxEvaluationTimeout)
		return result
	}
	if limits.MaxInputBytes <= 0 || limits.MaxInputBytes > DefaultMaxInputBytes {
		result.Error = fmt.Sprintf("maximum input size must be between 1 and %d bytes", DefaultMaxInputBytes)
		return result
	}
	evaluationContext, cancel := context.WithTimeout(ctx, limits.EvaluationTimeout)
	defer cancel()
	if err := evaluationContext.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			result.Error = "evaluation exceeded its time limit before it started"
		} else {
			result.Error = "evaluation was canceled before it started"
		}
		return result
	}
	if err := system.Validate(); err != nil {
		result.Error = fmt.Sprintf("validate System Model: %v", err)
		return result
	}
	if err := manifest.ValidateCompatibility(policy.Manifest, system); err != nil {
		result.Error = fmt.Sprintf("validate policy manifest: %v", err)
		return result
	}
	if strings.TrimSpace(policy.Module) == "" {
		result.Error = "policy Rego module is empty"
		return result
	}
	if len(policy.Module) > manifest.MaxModuleBytes {
		result.Error = fmt.Sprintf("policy Rego module exceeds size limit of %d bytes", manifest.MaxModuleBytes)
		return result
	}
	inputBytes, err := model.CanonicalJSON(system)
	if err != nil {
		result.Error = fmt.Sprintf("encode System Model: %v", err)
		return result
	}
	if len(inputBytes) > limits.MaxInputBytes {
		result.Error = fmt.Sprintf("System Model exceeds input size limit of %d bytes", limits.MaxInputBytes)
		return result
	}
	var input map[string]any
	if err := json.Unmarshal(inputBytes, &input); err != nil {
		result.Error = fmt.Sprintf("decode canonical System Model: %v", err)
		return result
	}
	capabilities := ast.CapabilitiesForThisVersion()
	capabilities.AllowNet = []string{}
	prepared, err := rego.New(
		rego.Query(policy.Manifest.Query),
		rego.Module(policy.Path, policy.Module),
		rego.Input(input),
		rego.Capabilities(capabilities),
		rego.UnsafeBuiltins(unsafeBuiltins),
	).PrepareForEval(evaluationContext)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(evaluationContext.Err(), context.DeadlineExceeded) {
			result.Error = fmt.Sprintf("prepare Rego policy %q: preparation exceeded its time limit", policy.Manifest.ID)
		} else if strings.Contains(strings.ToLower(err.Error()), "unsafe") {
			result.Error = fmt.Sprintf("prepare Rego policy %q: policy uses a disabled built-in", policy.Manifest.ID)
		} else {
			result.Error = fmt.Sprintf("prepare Rego policy %q: policy could not be compiled", policy.Manifest.ID)
		}
		return result
	}
	evaluated, err := prepared.Eval(evaluationContext)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(evaluationContext.Err(), context.DeadlineExceeded) {
			result.Error = fmt.Sprintf("evaluate Rego policy %q: evaluation exceeded its time limit", policy.Manifest.ID)
		} else {
			result.Error = fmt.Sprintf("evaluate Rego policy %q: policy evaluation failed", policy.Manifest.ID)
		}
		return result
	}
	if err := evaluationContext.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			result.Error = fmt.Sprintf("evaluate Rego policy %q: evaluation exceeded its time limit", policy.Manifest.ID)
		} else {
			result.Error = fmt.Sprintf("evaluate Rego policy %q: evaluation was canceled", policy.Manifest.ID)
		}
		return result
	}
	if len(evaluated) != 1 || len(evaluated[0].Expressions) != 1 {
		result.Error = "policy query must return exactly one result document"
		return result
	}
	document, ok := evaluated[0].Expressions[0].Value.(map[string]interface{})
	if !ok {
		result.Error = "policy query result must be an object"
		return result
	}
	if err := validateDocumentKeys(document); err != nil {
		result.Error = err.Error()
		return result
	}
	if rawViolations, ok := document["violations"].([]interface{}); ok && len(rawViolations) > MaxFindingCount {
		result.Error = fmt.Sprintf("policy result violations exceed limit of %d findings", MaxFindingCount)
		return result
	}
	if rawUnknowns, ok := document["unknowns"].([]interface{}); ok && len(rawUnknowns) > MaxFindingCount {
		result.Error = fmt.Sprintf("policy result unknowns exceed limit of %d findings", MaxFindingCount)
		return result
	}
	violations, err := validateFindings(document["violations"], "violations", system, true)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	unknowns, err := validateFindings(document["unknowns"], "unknowns", system, false)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Violations = violations
	result.Unknowns = unknowns
	result.CoverageDiagnostics, result.Error = checkCoverage(policy.Manifest, system)
	if result.Error != "" {
		result.Status = StatusError
		return result
	}
	switch {
	case len(result.Violations) > 0:
		result.Status = StatusFail
	case len(result.Unknowns) > 0 || len(result.CoverageDiagnostics) > 0:
		result.Status = StatusUnknown
	default:
		result.Status = StatusPass
	}
	return result
}

func validateDocumentKeys(document map[string]interface{}) error {
	if len(document) != 2 {
		return errors.New("policy result object must contain only violations and unknowns")
	}
	if _, ok := document["violations"]; !ok {
		return errors.New("policy result is missing violations")
	}
	if _, ok := document["unknowns"]; !ok {
		return errors.New("policy result is missing unknowns")
	}
	return nil
}

func validateFindings(raw interface{}, field string, system model.Model, evidenceRequired bool) ([]Finding, error) {
	items, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("policy result %s must be an array", field)
	}
	findings := make([]Finding, 0, len(items))
	for index, item := range items {
		object, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("policy result %s[%d] must be an object", field, index)
		}
		if err := validateFindingKeys(object, field, index); err != nil {
			return nil, err
		}
		message, ok := object["message"].(string)
		if !ok || strings.TrimSpace(message) == "" || message != strings.TrimSpace(message) {
			return nil, fmt.Errorf("policy result %s[%d].message must be non-empty and trimmed", field, index)
		}
		subject, ok := object["subject"].(string)
		if !ok || !modelContainsID(system, subject) {
			return nil, fmt.Errorf("policy result %s[%d].subject references an unknown model ID", field, index)
		}
		finding := Finding{Message: message, Subject: subject, Related: []string{}, Evidence: []model.Evidence{}}
		if relatedRaw, exists := object["related"]; exists {
			related, ok := relatedRaw.([]interface{})
			if !ok {
				return nil, fmt.Errorf("policy result %s[%d].related must be an array", field, index)
			}
			for relatedIndex, item := range related {
				id, ok := item.(string)
				if !ok || !modelContainsID(system, id) {
					return nil, fmt.Errorf("policy result %s[%d].related[%d] references an unknown model ID", field, index, relatedIndex)
				}
				finding.Related = append(finding.Related, id)
			}
			finding.Related = uniqueSorted(finding.Related)
		}
		if evidenceRaw, exists := object["evidence"]; exists {
			evidenceItems, ok := evidenceRaw.([]interface{})
			if !ok {
				return nil, fmt.Errorf("policy result %s[%d].evidence must be an array", field, index)
			}
			seen := map[string]bool{}
			for evidenceIndex, entry := range evidenceItems {
				id, err := evidenceID(entry)
				if err != nil {
					return nil, fmt.Errorf("policy result %s[%d].evidence[%d]: %w", field, index, evidenceIndex, err)
				}
				source, exists := system.Evidence[id]
				if !exists {
					return nil, fmt.Errorf("policy result %s[%d].evidence[%d] references unknown evidence", field, index, evidenceIndex)
				}
				if !seen[id] {
					finding.Evidence = append(finding.Evidence, source)
					seen[id] = true
				}
			}
		}
		if evidenceRequired && len(finding.Evidence) == 0 {
			return nil, fmt.Errorf("policy result %s[%d] must reference at least one evidence record", field, index)
		}
		if field == "unknowns" {
			reason, ok := object["reason"].(string)
			if !ok || strings.TrimSpace(reason) == "" || reason != strings.TrimSpace(reason) {
				return nil, fmt.Errorf("policy result %s[%d].reason must be non-empty and trimmed", field, index)
			}
			finding.Reason = reason
		} else if _, exists := object["reason"]; exists {
			return nil, fmt.Errorf("policy result %s[%d].reason is only valid for unknown findings", field, index)
		}
		findings = append(findings, finding)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Subject != findings[j].Subject {
			return findings[i].Subject < findings[j].Subject
		}
		if findings[i].Message != findings[j].Message {
			return findings[i].Message < findings[j].Message
		}
		return findings[i].Reason < findings[j].Reason
	})
	return findings, nil
}

func validateFindingKeys(object map[string]interface{}, field string, index int) error {
	allowed := map[string]bool{"message": true, "subject": true, "related": true, "evidence": true, "reason": true}
	for key := range object {
		if !allowed[key] {
			return fmt.Errorf("policy result %s[%d] contains unknown field %q", field, index, key)
		}
	}
	for _, required := range []string{"message", "subject"} {
		if _, exists := object[required]; !exists {
			return fmt.Errorf("policy result %s[%d] is missing %s", field, index, required)
		}
	}
	if field == "unknowns" {
		if _, exists := object["reason"]; !exists {
			return fmt.Errorf("policy result %s[%d] is missing reason", field, index)
		}
	}
	return nil
}

func evidenceID(raw interface{}) (string, error) {
	switch value := raw.(type) {
	case string:
		return value, nil
	case map[string]interface{}:
		id, ok := value["id"].(string)
		if ok && id != "" {
			return id, nil
		}
	}
	return "", fmt.Errorf("must be an evidence ID or object with a non-empty id")
}

func modelContainsID(system model.Model, id string) bool {
	if _, ok := system.Nodes[id]; ok {
		return true
	}
	for _, edge := range system.Edges {
		if edge.ID == id {
			return true
		}
	}
	for _, fact := range system.Facts {
		if fact.ID == id {
			return true
		}
	}
	_, ok := system.Evidence[id]
	return ok
}

func checkCoverage(policy manifest.Manifest, system model.Model) ([]CoverageDiagnostic, string) {
	diagnostics := make([]CoverageDiagnostic, 0)
	for _, requirement := range policy.Requires {
		matching := make([]model.Coverage, 0)
		for _, coverage := range system.Coverage {
			if coverage.Feature != requirement.Feature || coverage.Scope != requirement.Scope {
				continue
			}
			if requirement.ScopeID != "" && coverage.ScopeID != requirement.ScopeID {
				continue
			}
			matching = append(matching, coverage)
		}
		if len(matching) == 0 {
			diagnostics = append(diagnostics, CoverageDiagnostic{
				Feature: requirement.Feature, Scope: requirement.Scope, ScopeID: requirement.ScopeID,
				Status: "missing", Reason: "required_coverage_missing",
			})
			continue
		}
		for _, coverage := range matching {
			if coverage.Status == "complete" {
				continue
			}
			reason := coverage.ReasonCode
			if reason == "" {
				reason = "required_coverage_incomplete"
			}
			diagnostics = append(diagnostics, CoverageDiagnostic{
				Feature: coverage.Feature, Scope: coverage.Scope, ScopeID: coverage.ScopeID,
				Status: coverage.Status, Reason: reason,
			})
			if coverage.Status == "error" {
				return sortedCoverageDiagnostics(diagnostics), fmt.Sprintf("required analysis coverage %s/%s reported an error", coverage.Feature, coverage.Scope)
			}
		}
	}
	return sortedCoverageDiagnostics(diagnostics), ""
}

func sortedCoverageDiagnostics(items []CoverageDiagnostic) []CoverageDiagnostic {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Feature != items[j].Feature {
			return items[i].Feature < items[j].Feature
		}
		if items[i].Scope != items[j].Scope {
			return items[i].Scope < items[j].Scope
		}
		return items[i].ScopeID < items[j].ScopeID
	})
	return items
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
