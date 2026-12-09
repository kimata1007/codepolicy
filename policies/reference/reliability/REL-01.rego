package codepolicy.reliability.rel01

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := array.concat(requests_without_timeout, nonpositive_timeouts)

requests_without_timeout := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	request := input.nodes[fact.subject]
	request_timeout_resolution(request) == "absent"
	finding := {"message": "external HTTP request has no timeout", "subject": request.id, "evidence": fact.evidence_ids}
]

nonpositive_timeouts := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	request := input.nodes[fact.subject]
	request_timeout_resolution(request) == "exact"
	duration := object.get(object.get(request.attributes, "codepolicy", {}), "request_timeout_ns", 0)
	duration <= 0
	finding := {"message": "external HTTP request timeout must be positive", "subject": request.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_requests, unknown_timeouts)

unresolved_requests := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty != "exact"
	request := input.nodes[fact.subject]
	finding := {"message": "HTTP request timeout cannot be verified", "reason": "the request or its timeout propagation is unresolved", "subject": request.id, "evidence": fact.evidence_ids}
]

unknown_timeouts := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	request := input.nodes[fact.subject]
	fact.certainty == "exact"
	request_timeout_resolution(request) == "unknown"
	finding := {"message": "HTTP request timeout cannot be verified", "reason": "the request or its timeout propagation is unresolved", "subject": request.id, "evidence": fact.evidence_ids}
]

request_timeout_resolution(request) := object.get(object.get(request.attributes, "codepolicy", {}), "request_timeout_resolution", "unknown")
