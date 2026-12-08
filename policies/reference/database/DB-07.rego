package codepolicy.database.db07

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	fact.certainty == "exact"
	owner := operation_owner(fact.subject)
	object.get(object.get(owner.attributes, "codepolicy", {}), "database_access", "") == "read_only"
	finding := {"message": "read-only component performs a database write", "subject": fact.subject, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(array.concat(unresolved_operations, unclassified_owners), unowned_operations)

unresolved_operations := [finding |
	some fact in input.facts
	is_database_operation(fact)
	fact.certainty != "exact"
	owner := operation_owner(fact.subject)
	object.get(object.get(owner.attributes, "codepolicy", {}), "database_access", "") == "read_only"
	finding := {"message": "read-only database operation cannot be classified", "reason": "the database operation is unresolved", "subject": fact.subject, "related": [owner.id], "evidence": fact.evidence_ids}
]

unclassified_owners := [finding |
	some fact in input.facts
	is_database_operation(fact)
	owner := operation_owner(fact.subject)
	object.get(object.get(owner.attributes, "codepolicy", {}), "database_access", "") == ""
	finding := {"message": "database access mode is not classified", "reason": "declare whether the owning function is read_only or read_write", "subject": fact.subject, "related": [owner.id], "evidence": fact.evidence_ids}
]

unowned_operations := [finding |
	some fact in input.facts
	is_database_operation(fact)
	not has_owner(fact.subject)
	finding := {"message": "database operation has no containing function in the model", "reason": "operation ownership is unresolved", "subject": fact.subject, "evidence": fact.evidence_ids}
]

is_database_operation(fact) if fact.kind == "database.read"
is_database_operation(fact) if fact.kind == "database.write"
is_database_operation(fact) if fact.kind == "database.query"

operation_owner(operation_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
	owner := input.nodes[edge.from]
}

has_owner(operation_id) if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
}
