package codepolicy.communication.com08

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	owner := operation_owner(operation.id)
	object.get(object.get(owner.attributes, "codepolicy", {}), "external_communication_forbidden", "") == "true"
	object.get(object.get(operation.attributes, "codepolicy", {}), "destination_type", "") == "external"
	finding := {"message": "classified component performs external communication", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(unclassified_destinations, unresolved_calls)

unclassified_destinations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	operation := input.nodes[fact.subject]
	owner := operation_owner(operation.id)
	object.get(object.get(owner.attributes, "codepolicy", {}), "external_communication_forbidden", "") == "true"
	not request_destination_is_resolved(fact, operation)
	finding := {"message": "external communication cannot be ruled out", "subject": operation.id, "reason": "request destination must be resolved and classified as internal or external", "evidence": fact.evidence_ids}
]

unresolved_calls := [finding |
	some fact in input.facts
	fact.kind == "call.unresolved"
	owner := input.nodes[fact.subject]
	object.get(object.get(owner.attributes, "codepolicy", {}), "external_communication_forbidden", "") == "true"
	finding := {"message": "external communication cannot be ruled out", "subject": fact.subject, "reason": "the classified component contains an unresolved call", "evidence": fact.evidence_ids}
]

operation_owner(operation_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
	owner := input.nodes[edge.from]
}

request_destination_is_resolved(fact, operation) if {
	fact.certainty == "exact"
	object.get(object.get(operation.attributes, "codepolicy", {}), "destination_type", "") == "external"
}

request_destination_is_resolved(fact, operation) if {
	fact.certainty == "exact"
	object.get(object.get(operation.attributes, "codepolicy", {}), "destination_type", "") == "internal"
}
