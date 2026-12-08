package codepolicy.communication.com02

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	owner := request_owner(operation.id)
	governed(owner)
	destination := object.get(object.get(operation.attributes, "codepolicy", {}), "destination_component", "")
	allowed := split(object.get(object.get(owner.attributes, "codepolicy", {}), "allowed_destinations", ""), ",")
	destination != ""
	not destination_is_allowed(destination, allowed)
	finding := {"message": "request targets a component outside the allowed communication set", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_requests, unclassified_destinations)

unresolved_requests := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty != "exact"
	operation := input.nodes[fact.subject]
	owner := request_owner(operation.id)
	governed(owner)
	finding := {"message": "request destination cannot be checked against the allowed component set", "subject": operation.id, "reason": "the request operation is not exact", "evidence": fact.evidence_ids}
]

unclassified_destinations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	owner := request_owner(operation.id)
	governed(owner)
	object.get(object.get(operation.attributes, "codepolicy", {}), "destination_component", "") == ""
	finding := {"message": "request destination cannot be checked against the allowed component set", "subject": operation.id, "reason": "classify the request destination component", "evidence": fact.evidence_ids}
]

request_owner(operation_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
	owner := input.nodes[edge.from]
}

governed(owner) if {
	object.get(object.get(owner.attributes, "codepolicy", {}), "communication_governed", "") == "true"
}

destination_is_allowed(destination, allowed) if {
	destination in allowed
}
