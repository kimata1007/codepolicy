package codepolicy.security.sec10

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "process.exec"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "untrusted_input", "") == "true"
	has_direct_parameter_flow(operation)
	finding := {"message": "untrusted function parameter flows directly to an OS command", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind == "process.exec"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "untrusted_input", "") == "true"
	not has_direct_parameter_flow(operation)
	finding := {"message": "command argument safety cannot be established", "subject": operation.id, "reason": "the input may reach the command through an alias or transformation not proven by the current data-flow model", "evidence": fact.evidence_ids}
]

has_direct_parameter_flow(operation) if {
	some edge in input.edges
	edge.kind == "flows_to"
	direct_call_flow_target(edge, operation)
	data_flow_kind := object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", object.get(object.get(edge.attributes, "typescript", {}), "data_flow_kind", ""))
	data_flow_kind == "direct_call_argument"
	value := input.nodes[edge.from]
	value_kind := object.get(object.get(value.attributes, "go", {}), "value_kind", object.get(object.get(value.attributes, "typescript", {}), "value_kind", ""))
	value_kind == "parameter"
}

direct_call_flow_target(edge, operation) if {
	edge.to == operation.id
}

direct_call_flow_target(edge, operation) if {
	ssa_operation_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	ssa_operation_id != ""
	target := input.nodes[edge.to]
	target.name == ssa_operation_id
}
