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
	has_preceding_call(owner.id, operation)
	not has_shared_tenant_validation(owner.id, operation)
	finding := {"message": "tenant validation cannot be proven for this database access", "subject": operation.id, "reason": "the preceding call is unclassified or does not receive the same direct tenant parameter", "evidence": fact.evidence_ids}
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
	operation_ssa := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	some use in input.edges
	use.kind == "flows_to"
	object.get(object.get(use.attributes, "go", {}), "data_flow_kind", "") == "direct_call_argument"
	database_block := input.nodes[use.to]
	database_block.name == operation_ssa
	tenant_parameter := input.nodes[use.from]
	object.get(object.get(tenant_parameter.attributes, "go", {}), "value_kind", "") == "parameter"
	some call in input.edges
	call.kind == "calls"
	call.from == owner_id
	some evidence_id in call.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[call.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "tenant_validation"
	guard_ssa := object.get(object.get(call.attributes, "go", {}), "ssa_operation_id", "")
	some guard_use in input.edges
	guard_use.kind == "flows_to"
	guard_use.from == tenant_parameter.id
	object.get(object.get(guard_use.attributes, "go", {}), "data_flow_kind", "") == "direct_call_argument"
	guard_block := input.nodes[guard_use.to]
	guard_block.name == guard_ssa
}

source_precedes(first, second) if {
	first.start_line < second.start_line
}

source_precedes(first, second) if {
	first.start_line == second.start_line
	first.start_column < second.start_column
}
