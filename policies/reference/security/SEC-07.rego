package codepolicy.security.sec07

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	operation := input.nodes[fact.subject]
	object.get(object.get(operation.attributes, "codepolicy", {}), "request_scheme", "") == "http"
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "plaintext_http_forbidden", "") == "true"
	finding := {"message": "classified communication uses plain HTTP", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "plaintext_http_forbidden", "") == "true"
	object.get(object.get(operation.attributes, "codepolicy", {}), "request_scheme_resolution", "") != "exact"
	finding := {"message": "request protocol cannot be determined", "subject": operation.id, "reason": "the URL is dynamic or the request was constructed indirectly", "evidence": fact.evidence_ids}
]
