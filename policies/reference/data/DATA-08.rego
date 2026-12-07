package codepolicy.data.data08

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "personal_data_input", "") == "true"
	object.get(object.get(owner.attributes, "codepolicy", {}), "analytics_service", "") == "true"
	has_direct_parameter_flow(operation)
	finding := {"message": "personal data is sent to an analytics service", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(request_unknowns, unresolved_analytics_calls)

request_unknowns := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "personal_data_input", "") == "true"
	service := object.get(object.get(owner.attributes, "codepolicy", {}), "analytics_service", "")
	unknown_analytics_request(fact, operation, service)
	finding := {"message": "personal data transmission to an analytics service cannot be ruled out", "subject": operation.id, "reason": "the service identity or personal-data flow is not proven by current Go analysis", "evidence": fact.evidence_ids}
]

unknown_analytics_request(fact, _, _) if {
	fact.certainty != "exact"
}

unknown_analytics_request(_, _, service) if {
	service == ""
}

unknown_analytics_request(_, operation, service) if {
	service == "true"
	not has_direct_parameter_flow(operation)
}

unresolved_analytics_calls := [finding |
	some fact in input.facts
	fact.kind == "call.unresolved"
	owner := input.nodes[fact.subject]
	object.get(object.get(owner.attributes, "codepolicy", {}), "personal_data_input", "") == "true"
	object.get(object.get(owner.attributes, "codepolicy", {}), "analytics_service", "") != "false"
	finding := {"message": "personal data transmission to an analytics service cannot be ruled out", "subject": owner.id, "reason": "the classified function contains a call whose target is unresolved", "evidence": fact.evidence_ids}
]

has_direct_parameter_flow(operation) if {
	ssa_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "direct_call_argument"
	call_block := input.nodes[edge.to]
	call_block.name == ssa_id
	value := input.nodes[edge.from]
	object.get(object.get(value.attributes, "go", {}), "value_kind", "") == "parameter"
}

has_direct_parameter_flow(operation) if {
	edge := input.edges[_]
	edge.kind == "flows_to"
	edge.to == operation.id
	object.get(object.get(edge.attributes, "typescript", {}), "data_flow_kind", "") == "direct_call_argument"
	value := input.nodes[edge.from]
	object.get(object.get(value.attributes, "typescript", {}), "value_kind", "") == "parameter"
}
