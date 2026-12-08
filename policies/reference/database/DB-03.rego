package codepolicy.database.db03

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some operation in transactional_writes
	operation.attributes.codepolicy.rollback_on_error_resolution == "exact"
	object.get(operation.attributes.codepolicy, "rollback_on_error_guarantee", "") != "all_error_paths"
	finding := {"message": "database update error paths do not all roll back the active transaction", "subject": operation.subject, "related": transaction_begins(operation), "evidence": array.concat(operation.evidence_ids, transaction_evidence(operation))}
]

unknowns := [finding |
	some operation in transactional_writes
	object.get(operation.attributes.codepolicy, "rollback_on_error_resolution", "") != "exact"
	finding := {"message": "rollback handling for a database update error cannot be established", "reason": "the database error result or its control-flow path is unresolved", "subject": operation.subject, "related": transaction_begins(operation), "evidence": array.concat(operation.evidence_ids, transaction_evidence(operation))}
]

transactional_writes := [operation |
	some operation in input.facts
	operation.kind == "database.write"
	some begin in input.facts
	begin.kind == "transaction.begin"
	begin.subject in operation.related
]

transaction_begins(operation) := begins if {
	begins := [begin.subject |
		some begin in input.facts
		begin.kind == "transaction.begin"
		begin.subject in operation.related
	]
}

transaction_evidence(operation) := evidence if {
	evidence := [evidence_id |
		some fact in input.facts
		fact.subject in operation.related
		fact.kind in {"transaction.begin", "transaction.rollback"}
		some evidence_id in fact.evidence_ids
	]
}
