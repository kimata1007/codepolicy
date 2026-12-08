package codepolicy.communication.com03

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	request := input.nodes[fact.subject]
	owner := request_owner(request.id)
	governed(owner)
	actual := object.get(object.get(request.attributes, "codepolicy", {}), "destination_component", "")
	required := object.get(object.get(owner.attributes, "codepolicy", {}), "required_gateway", "")
	actual != ""
	required != ""
	actual != required
	finding := {"message": "request bypasses the required gateway component", "subject": request.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	request := input.nodes[fact.subject]
	owner := request_owner(request.id)
	governed(owner)
	object.get(object.get(owner.attributes, "codepolicy", {}), "required_gateway", "") != ""
	object.get(object.get(request.attributes, "codepolicy", {}), "destination_component", "") == ""
	finding := {"message": "request route cannot be compared with its required gateway", "subject": request.id, "reason": "classify the request destination component", "evidence": fact.evidence_ids}
]

request_owner(request_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == request_id
	owner := input.nodes[edge.from]
}

governed(owner) if {
	object.get(object.get(owner.attributes, "codepolicy", {}), "communication_governed", "") == "true"
}
