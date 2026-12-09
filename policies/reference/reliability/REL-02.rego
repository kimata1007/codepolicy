package codepolicy.reliability.rel02

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

database_operations := {"database.read", "database.write", "database.query"}

violations := array.concat(operations_without_timeout, nonpositive_timeouts)

operations_without_timeout := [finding |
	some fact in input.facts
	fact.kind in database_operations
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	database_timeout_resolution(operation) == "absent"
	finding := {"message": "database operation has no timeout", "subject": operation.id, "evidence": fact.evidence_ids}
]

nonpositive_timeouts := [finding |
	some fact in input.facts
	fact.kind in database_operations
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	database_timeout_resolution(operation) == "exact"
	duration := object.get(object.get(operation.attributes, "codepolicy", {}), "database_timeout_ns", 0)
	duration <= 0
	finding := {"message": "database operation timeout must be positive", "subject": operation.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_operations, unknown_timeouts)

unresolved_operations := [finding |
	some fact in input.facts
	fact.kind in database_operations
	fact.certainty != "exact"
	operation := input.nodes[fact.subject]
	finding := {"message": "database operation timeout cannot be verified", "reason": "the operation or its timeout propagation is unresolved", "subject": operation.id, "evidence": fact.evidence_ids}
]

unknown_timeouts := [finding |
	some fact in input.facts
	fact.kind in database_operations
	operation := input.nodes[fact.subject]
	fact.certainty == "exact"
	database_timeout_resolution(operation) == "unknown"
	finding := {"message": "database operation timeout cannot be verified", "reason": "the timeout value or propagation is unresolved or unsupported", "subject": operation.id, "evidence": fact.evidence_ids}
]

database_timeout_resolution(operation) := object.get(object.get(operation.attributes, "codepolicy", {}), "database_timeout_resolution", "unknown")
