package codepolicy.communication.com01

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
	forbidden := split(object.get(object.get(owner.attributes, "codepolicy", {}), "forbidden_destinations", ""), ",")
	destination != ""
	destination in forbidden
	finding := {"message": "request targets a component forbidden by its source component policy", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_requests, unclassified_destinations)

unresolved_requests := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty != "exact"
	operation := input.nodes[fact.subject]
	owner := request_owner(operation.id)
	governed(owner)
	finding := {"message": "component destination cannot be checked against the communication rule", "subject": operation.id, "reason": "the request operation is not exact", "evidence": fact.evidence_ids}
]

unclassified_destinations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	owner := request_owner(operation.id)
	governed(owner)
	object.get(object.get(operation.attributes, "codepolicy", {}), "destination_component", "") == ""
	finding := {"message": "component destination cannot be checked against the communication rule", "subject": operation.id, "reason": "classify the request destination component", "evidence": fact.evidence_ids}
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
