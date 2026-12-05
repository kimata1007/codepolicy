package codepolicy.domain.dom05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	some edge in input.edges
	edge.kind == "contains"
	edge.from == transfer.id
	some write in input.facts
	write.kind == "database.write"
	write.subject == edge.to
	object.get(object.get(write.attributes, "codepolicy", {}), "ssa_receiver_type", "") == "*database/sql.DB"
	finding := {"message": "money transfer writes directly through a database handle instead of a transaction", "subject": write.subject, "related": [transfer.id], "evidence": write.evidence_ids}
]

unknowns := array.concat(unobserved_transfer_writes, unresolved_write_transactions)

unobserved_transfer_writes := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	not transfer_has_database_write(transfer.id)
	finding := {"message": "transfer method has no resolved database write to verify", "subject": transfer.id, "related": [], "reason": "the Go slice requires an exact database.write fact before transaction coverage can be evaluated", "evidence": transfer.evidence_ids}
]

unresolved_write_transactions := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	some edge in input.edges
	edge.kind == "contains"
	edge.from == transfer.id
	some write in input.facts
	write.kind == "database.write"
	write.subject == edge.to
	object.get(object.get(write.attributes, "codepolicy", {}), "ssa_receiver_type", "") != "*database/sql.DB"
	not successful_transaction_for(write, transfer.id)
	finding := {"message": "database write could not be proven to use the transfer transaction", "subject": write.subject, "related": [transfer.id], "reason": "the write receiver must resolve to one transaction.begin handle with successful-path commit or rollback coverage", "evidence": write.evidence_ids}
]

transfer_has_database_write(transfer_id) if {
	some edge in input.edges
	edge.kind == "contains"
	edge.from == transfer_id
	some write in input.facts
	write.kind == "database.write"
	write.subject == edge.to
}

successful_transaction_for(write, transfer_id) if {
	object.get(object.get(write.attributes, "codepolicy", {}), "transaction_handle_resolution", "") == "exact"
	some begin_id in write.related
	some begin in input.facts
	begin.kind == "transaction.begin"
	begin.subject == begin_id
	object.get(object.get(begin.attributes, "codepolicy", {}), "outcome_attempt_guarantee", "") == "all_success_paths"
	some edge in input.edges
	edge.kind == "contains"
	edge.from == transfer_id
	edge.to == begin.subject
}
