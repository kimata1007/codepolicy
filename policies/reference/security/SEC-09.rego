package codepolicy.security.sec09

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "security.credential_literal"
	node := input.nodes[fact.subject]
	object.get(object.get(node.attributes, "codepolicy", {}), "security_role", "") == "credential"
	finding := {"message": "hard-coded credential literal is classified in source", "subject": node.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unclassified_credential_literals, incomplete_coverage)

unclassified_credential_literals := [finding |
	some fact in input.facts
	fact.kind == "security.credential_literal"
	node := input.nodes[fact.subject]
	object.get(object.get(node.attributes, "codepolicy", {}), "security_role", "") != "credential"
	regex.match("(?i)(password|passwd|token|secret|api.?key|client.?secret)", node.name)
	finding := {"message": "credential-like literal needs an explicit credential classification", "subject": node.id, "reason": "the declaration name suggests a credential but its use is unclassified", "evidence": fact.evidence_ids}
]

incomplete_coverage := [finding |
	some coverage in input.coverage
	coverage.feature == "credential_literals"
	coverage.scope == "repository"
	coverage.status != "complete"
	finding := {"message": "hard-coded credential coverage is incomplete", "reason": "Go string literal extraction did not cover the complete repository"}
]
