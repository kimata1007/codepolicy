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
	some fact in database_accesses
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

