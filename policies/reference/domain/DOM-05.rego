package codepolicy.domain.dom05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := array.concat(go_violations, typescript_direct_pool_writes)

go_violations := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	object.get(object.get(transfer.attributes, "go", {}), "declaration_id", "") != ""
	some edge in input.edges
	edge.kind == "contains"
	edge.from == transfer.id
	some write in input.facts
	write.kind == "database.write"
	write.subject == edge.to
	object.get(object.get(write.attributes, "codepolicy", {}), "ssa_receiver_type", "") == "*database/sql.DB"
	finding := {"message": "money transfer writes directly through a database handle instead of a transaction", "subject": write.subject, "related": [transfer.id], "evidence": write.evidence_ids}
]

typescript_direct_pool_writes := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	object.get(object.get(transfer.attributes, "typescript", {}), "declaration_id", "") != ""
	some edge in input.edges
	edge.kind == "contains"
	edge.from == transfer.id
	some write in input.facts
	write.kind == "database.write"
	write.subject == edge.to
	write_module := object.get(object.get(write.attributes, "codepolicy", {}), "module", "")
	write_module == "pg"
	write_attributes := object.get(write.attributes, "codepolicy", {})
	object.get(write_attributes, "database_handle_type_resolution", "") == "exact"
	contains(object.get(write_attributes, "database_handle_type", ""), "Pool")
	not typescript_successful_transaction_for(write, transfer.id)
	finding := {"message": "money transfer writes through a TypeScript connection pool without a proven transaction", "subject": write.subject, "related": [transfer.id], "evidence": write.evidence_ids}
]

unknowns := array.concat(array.concat(unobserved_transfer_writes, unresolved_write_transactions), array.concat(typescript_unobserved_transfers, typescript_unresolved_write_transactions))

unobserved_transfer_writes := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	object.get(object.get(transfer.attributes, "go", {}), "declaration_id", "") != ""
	not transfer_has_database_write(transfer.id)
	finding := {"message": "transfer method has no resolved database write to verify", "subject": transfer.id, "related": [], "reason": "the Go slice requires an exact database.write fact before transaction coverage can be evaluated", "evidence": transfer.evidence_ids}
]

unresolved_write_transactions := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	object.get(object.get(transfer.attributes, "go", {}), "declaration_id", "") != ""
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


typescript_unobserved_transfers := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	object.get(object.get(transfer.attributes, "typescript", {}), "declaration_id", "") != ""
	not transfer_has_database_write(transfer.id)
	finding := {"message": "transfer method has no resolved database write to verify", "subject": transfer.id, "related": [], "reason": "this TypeScript slice requires a recognized database.write operation before transaction coverage can be evaluated", "evidence": transfer.evidence_ids}
]

typescript_unresolved_write_transactions := [finding |
	some transfer_id
	transfer := input.nodes[transfer_id]
	transfer.kind == "method"
	object.get(object.get(transfer.attributes, "codepolicy", {}), "transfer_operation", "") == "true"
	object.get(object.get(transfer.attributes, "typescript", {}), "declaration_id", "") != ""
	some edge in input.edges
	edge.kind == "contains"
	edge.from == transfer.id
	some write in input.facts
	write.kind == "database.write"
	write.subject == edge.to
	object.get(object.get(write.attributes, "codepolicy", {}), "module", "") == "pg"
	not typescript_successful_transaction_for(write, transfer.id)
	write_attributes := object.get(write.attributes, "codepolicy", {})
	not typescript_resolved_pool_write(write_attributes)
	finding := {"message": "database write could not be proven to use the transfer transaction", "subject": write.subject, "related": [transfer.id], "reason": "the write needs a resolved transaction connection with a successful commit or rollback on every normal path", "evidence": write.evidence_ids}
]

typescript_successful_transaction_for(write, transfer_id) if {
	write_attributes := object.get(write.attributes, "codepolicy", {})
	handle := object.get(write_attributes, "database_handle_id", "")
	handle != ""
	object.get(write_attributes, "database_handle_resolution", "") == "exact"
	write_node := input.nodes[write.subject]
	writer_id := object.get(object.get(write_node.attributes, "typescript", {}), "caller", "")
	transfer := input.nodes[transfer_id]
	writer_id == object.get(object.get(transfer.attributes, "typescript", {}), "declaration_id", "")
	some begin in input.facts
	begin.kind == "transaction.begin"
	begin_attributes := object.get(begin.attributes, "codepolicy", {})
	object.get(begin_attributes, "database_handle_id", "") == handle
	object.get(begin_attributes, "database_handle_resolution", "") == "exact"
	object.get(begin_attributes, "outcome_attempt_guarantee", "") == "all_success_paths"
	begin_node := input.nodes[begin.subject]
	object.get(object.get(begin_node.attributes, "typescript", {}), "caller", "") == writer_id
	begin_block_id := object.get(object.get(begin_node.attributes, "codepolicy", {}), "control_flow_block", "")
	write_block_id := object.get(write_attributes, "control_flow_block", "")
	some begin_block_node_id
	begin_block_node := input.nodes[begin_block_node_id]
	object.get(object.get(begin_block_node.attributes, "typescript", {}), "block_id", "") == begin_block_id
	some write_block_node_id
	write_block_node := input.nodes[write_block_node_id]
	object.get(object.get(write_block_node.attributes, "typescript", {}), "block_id", "") == write_block_id
	typescript_transaction_block_dominates(begin_block_node.id, write_block_node.id)
}

typescript_transaction_block_dominates(block_id, block_id)

typescript_transaction_block_dominates(from, to) if {
	some dominance in input.edges
	dominance.kind == "control_flow_dominates"
	dominance.from == from
	dominance.to == to
}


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


typescript_resolved_pool_write(attributes) if {
	object.get(attributes, "database_handle_type_resolution", "") == "exact"
	contains(object.get(attributes, "database_handle_type", ""), "Pool")
}
