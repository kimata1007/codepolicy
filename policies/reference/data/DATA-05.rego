package codepolicy.data.data05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

storage_facts := {"database.write", "file.write", "cache.write"}

violations := [finding |
	some fact in input.facts
	fact.kind in storage_facts
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_storage_input", "") == "true"
	has_direct_parameter_flow(operation)
	finding := {"message": "sensitive input is stored without a proven encryption step", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind in storage_facts
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_storage_input", "") == "true"
	unproven_storage_flow(operation, fact)
	finding := {"message": "sensitive storage encryption cannot be proven", "subject": operation.id, "reason": "the storage operation, encryption, or data flow is not proven by the current analyzers", "evidence": fact.evidence_ids}
]

unproven_storage_flow(operation, fact) if {
	fact.certainty != "exact"
}

unproven_storage_flow(operation, _) if {
	not has_direct_parameter_flow(operation)
	not has_proven_encryption_flow(operation)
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

has_proven_encryption_flow(storage_operation) if {
	storage_id := object.get(object.get(storage_operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	some use_edge in input.edges
	use_edge.kind == "flows_to"
	object.get(object.get(use_edge.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	storage_call := input.nodes[use_edge.to]
	storage_call.name == storage_id
	stored_value := input.nodes[use_edge.from]
	some definition in input.edges
	definition.kind == "flows_to"
	object.get(object.get(definition.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
	definition.to == stored_value.id
	encryption_call := input.nodes[definition.from]
	some encryption_fact in input.facts
	encryption_fact.kind == "data.encrypt"
	encryption_operation := input.nodes[encryption_fact.subject]
	object.get(object.get(encryption_operation.attributes, "codepolicy", {}), "ssa_operation_id", "") == encryption_call.name
	has_direct_parameter_flow(encryption_operation)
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
