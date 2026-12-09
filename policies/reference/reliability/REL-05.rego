package codepolicy.reliability.rel05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

protected_requests := [fact |
	some fact in input.facts
	fact.kind == "network.request"
	request := input.nodes[fact.subject]
	object.get(object.get(request.attributes, "codepolicy", {}), "circuit_breaker_required", "false") == "true"
]

violations := [finding |
	some fact in protected_requests
	fact.certainty == "exact"
	request := input.nodes[fact.subject]
	breaker_status(request) == "fail"
	finding := {"message": "classified external HTTP request is not inside a supported circuit breaker", "subject": request.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_requests, unresolved_breaker)

unresolved_requests := [finding |
	some fact in protected_requests
	request := input.nodes[fact.subject]
	fact.certainty != "exact"
	finding := {"message": "circuit breaker coverage for classified HTTP request cannot be verified", "reason": "the request could not be resolved exactly", "subject": request.id, "evidence": fact.evidence_ids}
]

unresolved_breaker := [finding |
	some fact in protected_requests
	request := input.nodes[fact.subject]
	fact.certainty == "exact"
	breaker_status(request) == "unknown"
	finding := {"message": "circuit breaker coverage for classified HTTP request cannot be verified", "reason": "the request or breaker callback resolution is incomplete", "subject": request.id, "evidence": fact.evidence_ids}
]

has_exact_breaker(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	request_caller != ""
	some boundary in input.facts
	boundary.kind == "reliability.circuit_breaker"
	operation := input.nodes[boundary.subject]
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "circuit_breaker_callback_resolution", "unknown") == "exact"
	object.get(attributes, "circuit_breaker_callback_function", "") == request_caller
}

has_unknown_breaker(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	request_caller == ""
}

has_unknown_breaker(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	some boundary in input.facts
	boundary.kind == "reliability.circuit_breaker"
	operation := input.nodes[boundary.subject]
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "caller_function", "") == request_caller
	object.get(attributes, "circuit_breaker_callback_resolution", "unknown") != "exact"
}

has_unknown_breaker(request) if {
	request_caller := object.get(object.get(request.attributes, "codepolicy", {}), "caller_function", "")
	some boundary in input.facts
	boundary.kind == "reliability.circuit_breaker"
	operation := input.nodes[boundary.subject]
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "circuit_breaker_callback_resolution", "exact") == "exact"
	object.get(attributes, "circuit_breaker_callback_function", "") == ""
	request_caller == object.get(attributes, "caller_function", "")
}

breaker_status(request) := "pass" if has_exact_breaker(request)
breaker_status(request) := "unknown" if {
	not has_exact_breaker(request)
	has_unknown_breaker(request)
}
breaker_status(request) := "fail" if {
	not has_exact_breaker(request)
	not has_unknown_breaker(request)
}
