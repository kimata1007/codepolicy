package codepolicy.data.data02

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "log.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "credential_input", "") == "true"
	has_direct_parameter_flow(operation)
	finding := {"message": "credential input flows directly to a log operation", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind == "log.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "credential_input", "") == "true"
	not has_direct_parameter_flow(operation)
	finding := {"message": "password or token logging cannot be ruled out", "subject": operation.id, "reason": "credential input may reach logging through an alias or transformation not proven by current data flow", "evidence": fact.evidence_ids}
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
	some edge in input.edges
	edge.kind == "flows_to"
	edge.to == operation.id
	edge.certainty == "exact"
	object.get(object.get(edge.attributes, "typescript", {}), "data_flow_kind", "") == "direct_call_argument"
	value := input.nodes[edge.from]
	object.get(object.get(value.attributes, "typescript", {}), "value_kind", "") == "parameter"
}
