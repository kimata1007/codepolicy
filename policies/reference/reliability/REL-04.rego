package codepolicy.reliability.rel04

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

protected_requests := [fact |
	some fact in input.facts
	fact.kind == "network.request"
	request := input.nodes[fact.subject]
	object.get(object.get(request.attributes, "codepolicy", {}), "retry_required", "false") == "true"
]

violations := [finding |
	some fact in protected_requests
	fact.certainty == "exact"
	request := input.nodes[fact.subject]
	retry_status(request) == "fail"
	finding := {"message": "classified external HTTP request is not inside a supported retry callback", "subject": request.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_requests, unresolved_retry)

unresolved_requests := [finding |
	some fact in protected_requests
	request := input.nodes[fact.subject]
	fact.certainty != "exact"
	finding := {"message": "retry coverage for classified external HTTP request cannot be verified", "reason": "the request could not be resolved exactly", "subject": request.id, "evidence": fact.evidence_ids}
]

unresolved_retry := [finding |
	some fact in protected_requests
	request := input.nodes[fact.subject]
	fact.certainty == "exact"
	retry_status(request) == "unknown"
	finding := {"message": "retry coverage for classified external HTTP request cannot be verified", "reason": "the request or retry callback resolution is incomplete", "subject": request.id, "evidence": fact.evidence_ids}
]

has_exact_retry(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	request_caller != ""
	some boundary in input.facts
	boundary.kind == "retry.boundary"
	operation := input.nodes[boundary.subject]
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "retry_callback_resolution", "unknown") == "exact"
	object.get(attributes, "retry_callback_function", "") == request_caller
}

has_unknown_retry(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	request_caller == ""
}

has_unknown_retry(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	some boundary in input.facts
	boundary.kind == "retry.boundary"
	operation := input.nodes[boundary.subject]
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "caller_function", "") == request_caller
	object.get(attributes, "retry_callback_resolution", "unknown") != "exact"
}

has_unknown_retry(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	some boundary in input.facts
	boundary.kind == "retry.boundary"
	operation := input.nodes[boundary.subject]
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "retry_callback_resolution", "exact") == "exact"
	object.get(attributes, "retry_callback_function", "") == ""
	request_caller == object.get(attributes, "caller_function", "")
}

retry_status(request) := "pass" if has_exact_retry(request)
retry_status(request) := "unknown" if {
	not has_exact_retry(request)
	has_unknown_retry(request)
}
retry_status(request) := "fail" if {
	not has_exact_retry(request)
	not has_unknown_retry(request)
}
