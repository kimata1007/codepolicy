package codepolicy.database.db02

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some owner in write_owners
	writes := writes_for_owner(owner)
	count(writes) >= 2
	some first in writes
	some second in writes
	first.subject < second.subject
	different_transaction_state(first, second)
	finding := {"message": "database writes in one function do not share a transaction", "subject": first.subject, "related": [second.subject], "evidence": array.concat(first.evidence_ids, second.evidence_ids)}
]

unknowns := [finding |
	some owner in write_owners
	writes := writes_for_owner(owner)
	count(writes) >= 2
	some first in writes
	some second in writes
	first.subject < second.subject
	not different_transaction_state(first, second)
	not same_transaction(first, second)
	finding := {"message": "the transaction relationship between database writes cannot be established", "reason": "one or more database handles or transaction links are unresolved", "subject": first.subject, "related": [second.subject], "evidence": array.concat(first.evidence_ids, second.evidence_ids)}
]

write_owners := {owner |
	some fact in input.facts
	fact.kind == "database.write"
	owner := write_owner(fact.subject)
}

writes_for_owner(owner) := [fact |
	some fact in input.facts
	fact.kind == "database.write"
	write_owner(fact.subject) == owner
]

write_owner(operation_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
	owner := edge.from
}

different_transaction_state(first, second) if {
	transaction_is_linked(first)
	transaction_is_linked(second)
	not same_transaction(first, second)
}

different_transaction_state(first, second) if {
	transaction_is_linked(first)
	definitely_nontransactional_handle(second)
}

different_transaction_state(first, second) if {
	definitely_nontransactional_handle(first)
	transaction_is_linked(second)
}

different_transaction_state(first, second) if {
	definitely_nontransactional_handle(first)
	definitely_nontransactional_handle(second)
}

transaction_is_linked(fact) if {
	fact.attributes.codepolicy.transaction_handle_resolution == "exact"
	some related in fact.related
	some begin in input.facts
	begin.kind == "transaction.begin"
	begin.subject == related
}

same_transaction(first, second) if {
	transaction_is_linked(first)
	transaction_is_linked(second)
	some first_related in first.related
	some second_related in second.related
	first_related == second_related
}

definitely_nontransactional_handle(fact) if {
	type := object.get(fact.attributes.codepolicy, "ssa_receiver_type", "")
	object.get(fact.attributes.codepolicy, "transaction_handle_resolution", "") != "exact"
	endswith(type, "database/sql.DB")
}

definitely_nontransactional_handle(fact) if {
	object.get(fact.attributes.codepolicy, "module", "") == "pg"
	object.get(fact.attributes.codepolicy, "database_handle_type_resolution", "") == "exact"
	object.get(fact.attributes.codepolicy, "database_handle_type", "") == "Pool"
	object.get(fact.attributes.codepolicy, "transaction_handle_resolution", "") != "exact"
}
