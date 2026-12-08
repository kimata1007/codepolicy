package codepolicy.database.db06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	database_operation(fact)
	fact.certainty == "exact"
	owner := operation_owner(fact.subject)
	role := object.get(object.get(owner.attributes, "codepolicy", {}), "role", "")
	role != ""
	role != "repository"
	finding := {"message": "database operation is outside a classified repository", "subject": fact.subject, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(array.concat(unresolved_operations, unclassified_owners), unowned_operations)

unresolved_operations := [finding |
	some fact in input.facts
	database_operation(fact)
	fact.certainty != "exact"
	finding := {"message": "database operation ownership cannot be verified", "reason": "the database operation is unresolved", "subject": fact.subject, "evidence": fact.evidence_ids}
]

unclassified_owners := [finding |
	some fact in input.facts
	database_operation(fact)
	fact.certainty == "exact"
	owner := operation_owner(fact.subject)
	object.get(object.get(owner.attributes, "codepolicy", {}), "role", "") == ""
	finding := {"message": "database operation owner has no repository classification", "reason": "classify the containing function role as repository or another component role", "subject": fact.subject, "related": [owner.id], "evidence": fact.evidence_ids}
]

unowned_operations := [finding |
	some fact in input.facts
	database_operation(fact)
	fact.certainty == "exact"
	not has_owner(fact.subject)
	finding := {"message": "database operation has no containing function in the model", "reason": "operation ownership is unresolved", "subject": fact.subject, "evidence": fact.evidence_ids}
]

database_operation(fact) if fact.kind == "database.read"
database_operation(fact) if fact.kind == "database.write"
database_operation(fact) if fact.kind == "database.query"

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
