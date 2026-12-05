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
	has_direct_parameter_flow(operation.id)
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
	not has_direct_parameter_flow(operation.id)
	finding := {"message": "command argument safety cannot be established", "subject": operation.id, "reason": "the input may reach the command through an alias or transformation not proven by the current data-flow model", "evidence": fact.evidence_ids}
]

has_direct_parameter_flow(operation_id) if {
	operation := input.nodes[operation_id]
	ssa_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "direct_call_argument"
	call_block := input.nodes[edge.to]
	call_block.name == ssa_id
	value := input.nodes[edge.from]
	object.get(object.get(value.attributes, "go", {}), "value_kind", "") == "parameter"
}
