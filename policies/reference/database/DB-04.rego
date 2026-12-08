package codepolicy.database.db04

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some begin in input.facts
	begin.kind == "transaction.begin"
	begin.attributes.codepolicy.outcome_attempt_resolution == "exact"
	object.get(begin.attributes.codepolicy, "outcome_attempt_guarantee", "") != "all_success_paths"
	finding := {"message": "a successful transaction begin can reach a function exit without commit or rollback", "subject": begin.subject, "evidence": begin.evidence_ids}
]

unknowns := [finding |
	some begin in input.facts
	begin.kind == "transaction.begin"
	object.get(begin.attributes.codepolicy, "outcome_attempt_resolution", "") != "exact"
	finding := {"message": "transaction termination on every exit path cannot be established", "reason": "transaction identity or control-flow analysis is incomplete", "subject": begin.subject, "evidence": begin.evidence_ids}
]
