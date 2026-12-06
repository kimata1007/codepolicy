package codepolicy.security.sec11

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind in {"database.read", "database.write"}
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "tenant_scope_required", "") == "true"
	not has_preceding_call(owner.id, operation)
	not has_incomplete_call_graph
	finding := {"message": "tenant-scoped function accesses the database without a tenant check", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(unclassified_or_unproven_checks, incomplete_operation_coverage)

unclassified_or_unproven_checks := [finding |
	some fact in input.facts
	fact.kind in {"database.read", "database.write"}
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "tenant_scope_required", "") == "true"
	not has_shared_tenant_validation(owner.id, operation)
	may_be_unproven(owner.id, operation)
	finding := {"message": "tenant validation cannot be proven for this database access", "subject": operation.id, "reason": "the preceding call is unclassified, call-graph coverage is incomplete, or the same direct tenant parameter is not proven", "evidence": fact.evidence_ids}
]

incomplete_operation_coverage := [finding |
	some coverage in input.coverage
	coverage.feature == "semantic_operations"
	coverage.scope == "repository"
	coverage.status != "complete"
	finding := {"message": "tenant-scoped database operations may be missing", "reason": "semantic operation coverage is incomplete"}
]


has_preceding_call(owner_id, operation) if {
	some call in input.edges
	call.kind == "calls"
	call.from == owner_id
	some evidence_id in call.evidence_ids
	evidence := input.evidence[evidence_id]
	source_precedes(evidence.location, operation.location)
}

has_shared_tenant_validation(owner_id, operation) if {
	some use in input.edges
	use.kind == "flows_to"
	direct_data_flow_kind(use) == "direct_call_argument"
	direct_flow_targets_operation(use, operation)
	tenant_parameter := input.nodes[use.from]
	is_parameter(tenant_parameter)
	some call in input.edges
	call.kind == "calls"
	call.from == owner_id
	some evidence_id in call.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[call.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "tenant_validation"
	call_uses_same_parameter(call, target, tenant_parameter)
}

direct_data_flow_kind(edge) := object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", object.get(object.get(edge.attributes, "typescript", {}), "data_flow_kind", ""))

direct_flow_targets_operation(edge, operation) if {
	edge.to == operation.id
}

direct_flow_targets_operation(edge, operation) if {
	ssa_operation_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	ssa_operation_id != ""
	target := input.nodes[edge.to]
	target.name == ssa_operation_id
}

is_parameter(value) if {
	value_kind := object.get(object.get(value.attributes, "go", {}), "value_kind", object.get(object.get(value.attributes, "typescript", {}), "value_kind", ""))
	value_kind == "parameter"
}

call_uses_same_parameter(call, target, parameter) if {
	some use in input.edges
	use.kind == "flows_to"
	use.from == parameter.id
	direct_data_flow_kind(use) == "direct_call_argument"
	call_block := input.nodes[use.to]
	call_ssa := object.get(object.get(call.attributes, "go", {}), "ssa_operation_id", "")
	call_ssa != ""
	call_block.name == call_ssa
}

call_uses_same_parameter(call, target, parameter) if {
	some use in input.edges
	use.kind == "flows_to"
	use.from == parameter.id
	direct_data_flow_kind(use) == "call.argument"
	validated_parameter := input.nodes[use.to]
	validated_function := object.get(object.get(validated_parameter.attributes, "typescript", {}), "function_id", "")
	validated_function != ""
	target_declaration := object.get(object.get(target.attributes, "typescript", {}), "declaration_id", "")
	validated_function == target_declaration
}

source_precedes(first, second) if {
	first.start_line < second.start_line
}

source_precedes(first, second) if {
	first.start_line == second.start_line
	first.start_column < second.start_column
}

has_incomplete_call_graph if {
	some coverage in input.coverage
	coverage.feature == "call_graph"
	coverage.scope == "repository"
	coverage.status != "complete"
}

may_be_unproven(owner_id, operation) if {
	has_preceding_call(owner_id, operation)
}

may_be_unproven(_, _) if {
	has_incomplete_call_graph
}
