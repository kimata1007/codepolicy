package codepolicy.database.db01

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	fact.certainty == "exact"
	not transaction_is_linked(fact)
	definitely_nontransactional_handle(fact)
	finding := {"message": "database write uses a non-transactional database handle", "subject": fact.subject, "evidence": fact.evidence_ids}
]

unknowns := array.concat(uncertain_writes, unresolved_writes)

uncertain_writes := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	fact.certainty != "exact"
	not definitely_nontransactional_handle(fact)
	finding := {"message": "database transaction use cannot be established", "reason": "transaction handle identity or type is unresolved", "subject": fact.subject, "evidence": fact.evidence_ids}
]

unresolved_writes := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	fact.certainty == "exact"
	not transaction_is_linked(fact)
	not definitely_nontransactional_handle(fact)
	finding := {"message": "database transaction use cannot be established", "reason": "transaction handle identity or type is unresolved", "subject": fact.subject, "evidence": fact.evidence_ids}
]

transaction_is_linked(fact) if {
	fact.attributes.codepolicy.transaction_handle_resolution == "exact"
	some related in fact.related
	some begin in input.facts
	begin.subject == related
	begin.kind == "transaction.begin"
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
