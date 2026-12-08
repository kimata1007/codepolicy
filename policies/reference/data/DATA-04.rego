package codepolicy.data.data04

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "api.response"
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	object.get(object.get(operation.attributes, "codepolicy", {}), "body_write", false) == true
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "personal_data_input", "") == "true"
	has_direct_parameter_flow(operation)
	finding := {"message": "personal data flows directly to an API response body without a proven masking step", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind == "api.response"
	operation := input.nodes[fact.subject]
	object.get(object.get(operation.attributes, "codepolicy", {}), "body_write", false) == true
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "personal_data_input", "") == "true"
	unproven_response_flow(operation, fact)
	finding := {"message": "personal data may be returned by the API", "subject": operation.id, "reason": "response body association, masking, or indirect data flow is not proven by the current analyzers", "evidence": fact.evidence_ids}
]

unproven_response_flow(operation, fact) if {
	fact.certainty != "exact"
}

unproven_response_flow(operation, fact) if {
	not has_direct_parameter_flow(operation)
}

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
	some edge in input.edges
	edge.kind == "flows_to"
	edge.to == operation.id
	edge.certainty == "exact"
	object.get(object.get(edge.attributes, "typescript", {}), "data_flow_kind", "") == "direct_call_argument"
	value := input.nodes[edge.from]
	object.get(object.get(value.attributes, "typescript", {}), "value_kind", "") == "parameter"
}
